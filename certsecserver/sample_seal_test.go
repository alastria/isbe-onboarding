package certsec

import (
	"encoding/base64"
	"errors"
	"os"
	"testing"

	"github.com/alastria/isbe-onboarding/internal/cededseal"
	"github.com/alastria/isbe-onboarding/internal/models"
)

// TestSampleSeal presents a real seal (DER file in CEDED_SEAL_SAMPLE_CRT, for example the DigitelTS
// sample of ISBECORE-568) to CertSec, first with Alastria as the holder and then as if its own
// organization were the holder. It is skipped without the file: real certificates are not kept
// in the repository.
func TestSampleSeal(t *testing.T) {
	path := os.Getenv("CEDED_SEAL_SAMPLE_CRT")
	if path == "" {
		t.Skip("CEDED_SEAL_SAMPLE_CRT not set")
	}
	der, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)

	e := newTestEnv(t)
	cd, _, err := e.authenticate(t, header, b64).CertificateResult()
	if err != nil {
		t.Fatalf("rejected with Alastria as the holder: %v", err)
	}
	t.Logf("Alastria as the holder: org=%s country=%s o=%q cn=%q ceded=%v policies=%v",
		cd.OrganizationID, cd.Subject.Country, cd.Subject.Organization, cd.Subject.CommonName, cd.CededSeal, cd.Certificate.PolicyIdentifiers)
	if cd.CededSeal {
		t.Fatalf("a seal of another organization taken as ceded")
	}

	// As if the organization of the seal were the holder: its CN must name the beneficiary
	holder := cd.OrganizationID
	e.s.cededSeal = &cededseal.Config{HolderOrganizationIdentifier: holder}
	cd, _, err = e.authenticate(t, header, b64).CertificateResult()
	if err == nil {
		t.Logf("%s as the holder: ceded to org=%s country=%s", holder, cd.OrganizationID, cd.Subject.Country)
		return
	}
	if !errors.Is(err, cededseal.ErrNotACededSeal) || !errors.Is(err, models.ErrCertificateNotAuthorized) {
		t.Fatalf("unexpected rejection: %v", err)
	}
	t.Logf("%s as the holder: rejected: %v", holder, err)
}
