package certauth

import (
	"net/url"
	"strings"
	"testing"

	"github.com/alastria/isbe-onboarding/internal/models"
	"github.com/alastria/isbe-onboarding/types"
	"github.com/gofiber/fiber/v2"
)

const (
	sealHolder      = "VATES-G87936159"
	sealBeneficiary = "VATFR-FR12345678901"
)

// sealCN returns the CN of a seal ceded to the organization id, as DigitelTS writes it
func sealCN(id string) string { return "123456789 JEAN DUPONT (R: " + id + ")" }

// newCededSealData returns the certificate data of a seal of Alastria ceded to sealBeneficiary,
// as CertSec hands it over: the organization of the CN, its country and no organization name.
func newCededSealData(t *testing.T) *models.CertificateData {
	t.Helper()
	cd := newCertData(t, sealBeneficiary, false)
	cd.CededSeal = true
	cd.Subject.CommonName = sealCN(sealBeneficiary)
	cd.Subject.Organization = ""
	cd.Subject.Country = "FR"
	return cd
}

// A ceded seal is validated as eIDAS like any certificate, and an organization already registered
// with the holder's identifier is not taken for the beneficiary.
func TestCededSealValidatedAsEIDAS(t *testing.T) {
	for _, profile := range allProfiles {
		t.Run(string(profile), func(t *testing.T) {
			dssURL, calls := fakeDSS(t, "PASSED")
			e := newTestEnv(t, profile, dssURL)
			if _, err := e.raw.Exec(`INSERT INTO registrations (organization_identifier, organization, email, country) VALUES (?, 'ALASTRIA', 'alastria@example.com', 'ES')`, sealHolder); err != nil {
				t.Fatal(err)
			}
			cd := newCededSealData(t)
			p, body := e.certificateBack(t, cd)
			accepted, _ := p.AcceptedCertificate()
			if calls.Load() != 1 || accepted == nil || !accepted.EIDASCertificate || !accepted.CededSeal {
				t.Fatalf("dss_calls=%d accepted=%+v", calls.Load(), accepted)
			}
			if p.Completed() != nil || strings.Contains(body, "alastria@example.com") {
				t.Fatalf("the ceded seal used the registration of the holder")
			}
		})
	}
}

// The user enters the name of the organization and confirms its representative, prefilled with the
// person of the CN; the identifier and the country come from the seal.
func TestCededSealContractForm(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	cd := newCededSealData(t)
	p := e.newAuthProcess(cd, true, false)
	_, attempt, _ := p.CertificateResult()
	p.SetEmailVerification(attempt, "user@example.com", "123456")
	_, body := e.do(t, postForm(verifyEmailCodeEndpoint, url.Values{"auth_code": {p.Code}, "email": {"user@example.com"}, "verification_code": {"123456"}}))
	for _, want := range []string{
		`<input type="text" name="organization_name"`,
		`<input type="text" name="representative_name"`,
		`value="JEAN DUPONT"`,
		`<span class="contract-readonly">` + sealBeneficiary + `</span>`,
		`class="contract-readonly">Francia</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("form without %q", want)
		}
	}
	for _, notWant := range []string{`name="organization_name" value=""`, `(R:`, `123456789 JEAN`, `<input type="hidden" name="organization_name"`} {
		if strings.Contains(body, notWant) {
			t.Fatalf("form with %q", notWant)
		}
	}
}

func TestCededSealOrganizationNameRequired(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	cd := newCededSealData(t)
	for _, endpoint := range []string{presentContractForAcceptanceEndpoint, contractAcceptedEndpoint} {
		p := e.newAuthProcess(cd, true, false)
		setEmail(p, "user@example.com")
		resp, body := e.do(t, postForm(endpoint, url.Values{"auth_code": {p.Code}, "representative_email": {"user@example.com"}, "representative_name": {"Jean Dupont"}, "organization_name": {"  "}}))
		if resp.StatusCode != fiber.StatusBadRequest || !strings.Contains(body, "Missing organization name") {
			t.Fatalf("%s: status %d: %s", endpoint, resp.StatusCode, body)
		}
	}
}

// The country of the contract is the one of the seal, whatever the form says.
func TestCededSealCountryFromTheSeal(t *testing.T) {
	e := newTestEnv(t, types.PROFILE_ISBE_PRO, "")
	cd := newCededSealData(t)
	p := e.newAuthProcess(cd, true, false)
	setEmail(p, "user@example.com")
	resp, body := e.do(t, postForm(presentContractForAcceptanceEndpoint, url.Values{
		"auth_code": {p.Code}, "representative_email": {"user@example.com"}, "representative_name": {"Jean Dupont"},
		"organization_name": {"ACME SARL"}, "organization_country": {"ES"}, "organization_nif": {sealHolder},
	}))
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("status %d: %.300s", resp.StatusCode, body)
	}
	for _, want := range []string{"ACME SARL", sealBeneficiary, `name="organization_country" value="FR"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("contract without %q", want)
		}
	}
	if strings.Contains(body, sealHolder) {
		t.Fatalf("contract with the identifier of the holder")
	}
}

func TestCheckCededSealForm(t *testing.T) {
	cd := newCededSealData(t)
	form := &models.ContractForm{OrganizationName: " ACME SARL ", OrganizationCountry: "ES"}
	if err := checkCededSealForm(cd, form); err != nil || form.OrganizationName != "ACME SARL" || form.OrganizationCountry != "FR" {
		t.Fatalf("got %+v, %v", form, err)
	}
	// Other certificates keep the form as it comes
	cd.CededSeal = false
	form = &models.ContractForm{OrganizationCountry: "ES"}
	if err := checkCededSealForm(cd, form); err != nil || form.OrganizationCountry != "ES" {
		t.Fatalf("got %+v, %v", form, err)
	}
}
