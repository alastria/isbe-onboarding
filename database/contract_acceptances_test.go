package database

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/alastria/isbe-onboarding/types"
)

// Several processes sharing the database (each with its own connections) claim the same onboarding
// at once: exactly one takes the lease, and only it can record the steps.
func TestClaimContractAcceptanceAcrossConnections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.db")
	var dbs []*Database
	for range 8 {
		d, err := New(path, types.PROFILE_ISBE_PRO)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		dbs = append(dbs, d)
	}

	for round := range 5 {
		org := fmt.Sprintf("NTRNL-%08d", round)
		var owners atomic.Int32
		var winner atomic.Pointer[string]
		var wg sync.WaitGroup
		for i, d := range dbs {
			for j := range 4 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					owner := fmt.Sprintf("request-%d-%d", i, j)
					_, owned, err := d.ClaimContractAcceptance(org, "auth", "cert", owner, time.Minute)
					if err != nil {
						t.Error(err)
						return
					}
					if owned {
						owners.Add(1)
						winner.Store(&owner)
					}
				}()
			}
		}
		wg.Wait()
		if owners.Load() != 1 {
			t.Fatalf("%s: %d requests took the lease", org, owners.Load())
		}
		if err := dbs[0].MarkContractAcceptanceTMF(org, "request-x"); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("a request without the lease recorded a step: %v", err)
		}
		if err := dbs[1].CompleteContractAcceptance(org, *winner.Load(), "powers"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestContractAcceptanceLease(t *testing.T) {
	d := newTestDatabase(t)
	const org = "NTRNL-12345678"

	acc, owned, err := d.ClaimContractAcceptance(org, "auth-1", "cert-1", "r1", time.Minute)
	if err != nil || !owned || acc.Registered || acc.Completed() {
		t.Fatalf("first claim: %+v %v %v", acc, owned, err)
	}
	// Held: nobody else takes it
	if _, owned, _ := d.ClaimContractAcceptance(org, "auth-1", "cert-1", "r2", time.Minute); owned {
		t.Fatalf("lease taken while held")
	}
	// Released with nothing stored: anyone of the organization can take it
	if err := d.ReleaseContractAcceptance(org, "r1"); err != nil {
		t.Fatal(err)
	}
	if acc, owned, _ := d.ClaimContractAcceptance(org, "auth-2", "cert-2", "r3", time.Minute); !owned || acc.CertificateSHA256 != "cert-2" {
		t.Fatalf("free lease not taken: %+v", acc)
	}
	// Once registered, only the same certificate can resume it, and only when the lease expires
	if err := updateLeasedAcceptance(d.db, org, "r3", `registered = 1`); err != nil {
		t.Fatal(err)
	}
	if _, owned, _ := d.ClaimContractAcceptance(org, "auth-3", "cert-2", "r4", time.Minute); owned {
		t.Fatalf("lease taken before it expired")
	}
	if _, err := d.db.Exec(`UPDATE contract_acceptances SET lease_until = 1`); err != nil {
		t.Fatal(err)
	}
	if _, owned, _ := d.ClaimContractAcceptance(org, "auth-3", "cert-other", "r4", time.Minute); owned {
		t.Fatalf("registered onboarding taken over by another certificate")
	}
	acc, owned, _ = d.ClaimContractAcceptance(org, "auth-3", "cert-2", "r5", time.Minute)
	if !owned || !acc.Registered || acc.AuthCodeSHA256 != "auth-3" {
		t.Fatalf("expired lease not resumed: %+v", acc)
	}
	// The previous holder can no longer record anything
	if err := d.CompleteContractAcceptance(org, "r3", "powers"); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale holder completed it: %v", err)
	}
	if err := d.CompleteContractAcceptance(org, "r5", "powers"); err != nil {
		t.Fatal(err)
	}
	// Completed is final, also for the same process and certificate
	if acc, owned, _ := d.ClaimContractAcceptance(org, "auth-3", "cert-2", "r6", time.Minute); owned || !acc.Completed() || acc.Leased(time.Now()) {
		t.Fatalf("completed onboarding claimed: %+v", acc)
	}
}

// A registration stored for an acceptance is atomic with its step, and a lost lease stores nothing.
func TestCreateRegistrationForAcceptance(t *testing.T) {
	d, _, tsa := newRegistrationEnv(t)
	cd := testCertificateData()
	form := &models.ContractForm{OrganizationNif: cd.OrganizationID}

	if _, _, err := d.ClaimContractAcceptance(cd.OrganizationID, "auth", "cert", "r1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := d.CreateRegistrationForAcceptance(context.Background(), tsa, "r2", cd, "user@example.com", form, []byte("%PDF")); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("registration stored without the lease: %v", err)
	}
	if countRegistrations(t, d) != 0 || len(contractFiles(t)) != 0 {
		t.Fatalf("something stored without the lease")
	}
	if err := d.CreateRegistrationForAcceptance(context.Background(), tsa, "r1", cd, "user@example.com", form, []byte("%PDF")); err != nil {
		t.Fatal(err)
	}
	if acc, _ := d.GetContractAcceptance(cd.OrganizationID); !acc.Registered {
		t.Fatalf("step not recorded")
	}
	// The organization is registered: a second registration is ErrAlreadyRegistered and keeps the first contract
	if err := d.CreateRegistration(context.Background(), tsa, cd, "user@example.com", form, []byte("%PDF")); !errors.Is(err, ErrAlreadyRegistered) {
		t.Fatalf("second registration: %v", err)
	}
	if countRegistrations(t, d) != 1 || len(contractFiles(t)) != 1 {
		t.Fatalf("registrations %d, contract files %d", countRegistrations(t, d), len(contractFiles(t)))
	}
}
