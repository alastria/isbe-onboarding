package database

import (
	"database/sql"
	"errors"
	"time"

	"github.com/alastria/isbe-onboarding/internal/errl"
)

// The acceptance of the contract (ISBECORE-633) has side effects that must happen once per
// onboarding: the registration with its timestamped contract, the organization in TMF and the
// notification to Management. A contract_acceptances row, one per organization, records which of
// them are done and who is running them:
//
//   - A request runs the steps only while it holds the lease of the row (lease_owner, lease_until),
//     taken with a single atomic statement, so concurrent requests, in this or another process
//     sharing the database, never run them at the same time.
//   - Each step is recorded only by the holder of the lease. A request that fails releases the
//     lease, and a retry resumes from the first step not done. A lease that is not released (a
//     request that hung or a crash) expires, and then it can be taken again.
//   - The row is completed when Management returns the powers. A completed row is final.
//
// The external calls cannot be made exactly once: if the holder loses its lease while one of
// them is in progress (it took longer than the lease), the next holder repeats that call. The
// lease is much longer than the timeouts of those calls.

// TestOrganizationIdentifier is the organization used for tests, which can be registered again
// by a new onboarding (its registration is overwritten, see CreateRegistration).
const TestOrganizationIdentifier = "VATES-12345678J"

// ErrLeaseLost is returned when a step is recorded by a request that no longer holds the lease.
var ErrLeaseLost = errors.New("the lease of the contract acceptance was lost")

// ContractAcceptance is the state of the acceptance of the contract of an organization.
type ContractAcceptance struct {
	OrganizationIdentifier string
	AuthCodeSHA256         string // the authentication process that accepted the contract
	CertificateSHA256      string // the certificate that accepted it
	Registered             bool   // the registration and the contract are stored
	TMFDone                bool   // the organization was created in TMF
	Powers                 string // the powers returned by Management; not empty when completed
	LeaseUntil             time.Time
}

// Completed reports whether the onboarding completed: Management was notified.
func (a *ContractAcceptance) Completed() bool { return a.Powers != "" }

// Leased reports whether a request holds the lease at the given time.
func (a *ContractAcceptance) Leased(now time.Time) bool { return a.LeaseUntil.After(now) }

// ClaimContractAcceptance tries to take, for the request owner, the lease of the acceptance of
// the contract of the organization by the authentication process authCodeSHA256 with the
// certificate certificateSHA256. It returns the row after the attempt and whether the lease was
// taken. The lease is taken when:
//   - there is no row (a new onboarding), or
//   - the row is not completed, no request holds its lease, and either nothing was stored yet or
//     it is the same certificate (a retry, also from a new authentication process), or
//   - the row is a completed onboarding of the test organization by another process.
//
// When the lease is not taken, the caller decides from the row: a completed onboarding (by this
// process or not), one in progress, or one left incomplete by another certificate.
func (d *Database) ClaimContractAcceptance(organizationIdentifier, authCodeSHA256, certificateSHA256, owner string, lease time.Duration) (*ContractAcceptance, bool, error) {
	now := time.Now()
	until := now.Add(lease).UnixMilli()

	res, err := d.db.Exec(`INSERT INTO contract_acceptances (organization_identifier, auth_code_sha256, certificate_sha256, lease_owner, lease_until)
		VALUES (?, ?, ?, ?, ?) ON CONFLICT(organization_identifier) DO NOTHING`,
		organizationIdentifier, authCodeSHA256, certificateSHA256, owner, until)
	if err != nil {
		return nil, false, errl.Errorf("claiming the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 1 {
		acc, err := d.GetContractAcceptance(organizationIdentifier)
		return acc, err == nil, err
	}

	// The CASE expressions see the values before the update: only a completed row (the test
	// organization) is reset.
	res, err = d.db.Exec(`UPDATE contract_acceptances SET
			auth_code_sha256 = ?, certificate_sha256 = ?, lease_owner = ?, lease_until = ?,
			registered = CASE WHEN powers != '' THEN 0 ELSE registered END,
			tmf_done = CASE WHEN powers != '' THEN 0 ELSE tmf_done END,
			powers = '', updated_at = CURRENT_TIMESTAMP
		WHERE organization_identifier = ? AND lease_until <= ? AND (
			(powers = '' AND (registered = 0 OR certificate_sha256 = ?)) OR
			(powers != '' AND organization_identifier = ? AND auth_code_sha256 != ?))`,
		authCodeSHA256, certificateSHA256, owner, until,
		organizationIdentifier, now.UnixMilli(), certificateSHA256, TestOrganizationIdentifier, authCodeSHA256)
	if err != nil {
		return nil, false, errl.Errorf("claiming the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, errl.Errorf("claiming the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	acc, err := d.GetContractAcceptance(organizationIdentifier)
	if err != nil {
		return nil, false, err
	}
	return acc, n == 1, nil
}

// GetContractAcceptance returns the acceptance of the contract of the organization, or nil.
func (d *Database) GetContractAcceptance(organizationIdentifier string) (*ContractAcceptance, error) {
	acc := &ContractAcceptance{OrganizationIdentifier: organizationIdentifier}
	var leaseUntil int64
	err := d.db.QueryRow(`SELECT auth_code_sha256, certificate_sha256, registered, tmf_done, powers, lease_until
		FROM contract_acceptances WHERE organization_identifier = ?`, organizationIdentifier).
		Scan(&acc.AuthCodeSHA256, &acc.CertificateSHA256, &acc.Registered, &acc.TMFDone, &acc.Powers, &leaseUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, errl.Errorf("reading the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	acc.LeaseUntil = time.UnixMilli(leaseUntil)
	return acc, nil
}

// MarkContractAcceptanceTMF records that the organization was created in TMF.
func (d *Database) MarkContractAcceptanceTMF(organizationIdentifier, owner string) error {
	return d.updateLeasedAcceptance(organizationIdentifier, owner, `tmf_done = 1`)
}

// CompleteContractAcceptance records the powers returned by Management, which completes the
// onboarding, and releases the lease.
func (d *Database) CompleteContractAcceptance(organizationIdentifier, owner, powers string) error {
	if powers == "" {
		return errl.Errorf("completing the contract acceptance of %s without powers", organizationIdentifier)
	}
	return d.updateLeasedAcceptance(organizationIdentifier, owner, `powers = ?, lease_owner = '', lease_until = 0`, powers)
}

// ReleaseContractAcceptance releases the lease, if owner still holds it, so that a retry can go on
// at once. The steps done are kept.
func (d *Database) ReleaseContractAcceptance(organizationIdentifier, owner string) error {
	err := d.updateLeasedAcceptance(organizationIdentifier, owner, `lease_owner = '', lease_until = 0`)
	if errors.Is(err, ErrLeaseLost) {
		return nil
	}
	return err
}

// updateLeasedAcceptance sets the columns of the row if owner holds its lease, or returns ErrLeaseLost.
func (d *Database) updateLeasedAcceptance(organizationIdentifier, owner, set string, args ...any) error {
	return updateLeasedAcceptance(d.db, organizationIdentifier, owner, set, args...)
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func updateLeasedAcceptance(db execer, organizationIdentifier, owner, set string, args ...any) error {
	args = append(args, organizationIdentifier, owner)
	res, err := db.Exec(`UPDATE contract_acceptances SET `+set+`, updated_at = CURRENT_TIMESTAMP
		WHERE organization_identifier = ? AND lease_owner = ? AND lease_owner != ''`, args...)
	if err != nil {
		return errl.Errorf("updating the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return errl.Errorf("updating the contract acceptance of %s: %w", organizationIdentifier, err)
	}
	if n != 1 {
		return ErrLeaseLost
	}
	return nil
}
