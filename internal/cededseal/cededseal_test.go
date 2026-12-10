package cededseal

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"testing"

	"github.com/alastria/isbe-onboarding/internal/util/x509util"
)

const holder = "VATES-G87936159"

func TestParseCommonName(t *testing.T) {
	cases := []struct {
		cn          string
		wantID      string
		wantCountry string // empty: rejected
	}{
		{"VATFR-12345678901 onboarding ISBE", "VATFR-12345678901", "FR"},
		{"VATFR-12345678901", "VATFR-12345678901", "FR"},
		{"  NTRNL-12345678   Onboarding   isbe ", "NTRNL-12345678", "NL"},
		{"NTRNL-12345678 - onboarding ISBE", "NTRNL-12345678", "NL"},
		{"vatde-DE123456789 onboarding ISBE", "VATDE-DE123456789", "DE"},
		{"PSDBE-NBB-0123.456.789 onboarding ISBE", "PSDBE-NBB-0123.456.789", "BE"},
		{"nl:KVK-12345678 onboarding ISBE", "NL:KVK-12345678", "NL"},
		{"VATEL-123456789", "VATEL-123456789", "EL"},
		// Rejected
		{"", "", ""},
		{"ACME SARL", "", ""},                                 // the name of the company, no identifier
		{"ACME SARL onboarding ISBE", "", ""},                 // idem
		{"12345678901 onboarding ISBE", "", ""},               // bare national identifier: no country
		{"LEIXG-5493001KJTIIGC8Y1R12", "", ""},                // LEI: XG is not a country
		{"VATFR-12345678901 onboarding", "", ""},              // incomplete suffix
		{"VATFR-12345678901 other text", "", ""},              // unknown suffix
		{"VATFR- onboarding ISBE", "", ""},                    // empty identifier
		{"VATF1-123", "", ""},                                 // bad country code
		{"XYZFR-123", "", ""},                                 // unknown identity type
		{"VATFR-123;DROP onboarding ISBE", "", ""},            // unexpected characters
		{"VATFR-" + strings.Repeat("1", 123), "", ""},         // longer than 128 characters
		{"VATFR-123 onboarding ISBE onboarding ISBE", "", ""}, // repeated suffix
	}
	for _, tc := range cases {
		t.Run(tc.cn, func(t *testing.T) {
			b, err := ParseCommonName(tc.cn)
			if tc.wantCountry == "" {
				if !errors.Is(err, ErrNotACededSeal) {
					t.Fatalf("got %+v, %v; want ErrNotACededSeal", b, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if b.OrganizationIdentifier != tc.wantID || b.Country != tc.wantCountry {
				t.Fatalf("got %+v, want %s %s", b, tc.wantID, tc.wantCountry)
			}
		})
	}
}

func TestMaxLengthAccepted(t *testing.T) {
	cn := "VATFR-" + strings.Repeat("1", MaxCommonNameLength-len("VATFR-"))
	if _, err := ParseCommonName(cn); err != nil {
		t.Fatalf("CN of %d characters rejected: %v", len(cn), err)
	}
}

func TestIsHolderSeal(t *testing.T) {
	c := &Config{HolderOrganizationIdentifier: holder}
	cases := []struct {
		name    string
		cfg     *Config
		subject *x509util.ELSIName
		want    bool
	}{
		{"seal of the holder", c, &x509util.ELSIName{OrganizationIdentifier: holder, CommonName: "VATFR-1"}, true},
		{"seal of the holder in lower case", c, &x509util.ELSIName{OrganizationIdentifier: "vates-G87936159"}, true},
		{"representative of the holder", c, &x509util.ELSIName{OrganizationIdentifier: holder, GivenName: "Ana", Surname: "Lopez"}, false},
		{"representative of the holder with surname only", c, &x509util.ELSIName{OrganizationIdentifier: holder, Surname: "Lopez"}, false},
		{"another organization", c, &x509util.ELSIName{OrganizationIdentifier: "VATES-B00000000"}, false},
		{"no organizationIdentifier", c, &x509util.ELSIName{CommonName: "VATFR-1"}, false},
		{"disabled", &Config{}, &x509util.ELSIName{OrganizationIdentifier: holder}, false},
		{"nil config", nil, &x509util.ELSIName{OrganizationIdentifier: holder}, false},
		{"nil subject", c, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.IsHolderSeal(tc.subject); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBeneficiary(t *testing.T) {
	policy := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	other := asn1.ObjectIdentifier{0, 4, 0, 194112, 1, 1}
	seal := func(cn string) *x509util.ELSIName {
		return &x509util.ELSIName{OrganizationIdentifier: holder, Organization: "ALASTRIA", Country: "ES", CommonName: cn}
	}
	cases := []struct {
		name    string
		cfg     *Config
		cert    *x509.Certificate
		subject *x509util.ELSIName
		want    string // empty: rejected
	}{
		{"ceded seal", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal("VATFR-123 onboarding ISBE"), "VATFR-123"},
		{"ceded seal with the required policy", &Config{HolderOrganizationIdentifier: holder, PolicyOIDs: []string{policy.String()}}, &x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{other, policy}}, seal("VATFR-123"), "VATFR-123"},
		{"ceded seal without the required policy", &Config{HolderOrganizationIdentifier: holder, PolicyOIDs: []string{policy.String()}}, &x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{other}}, seal("VATFR-123"), ""},
		{"ceded seal to the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal(holder + " onboarding ISBE"), ""},
		{"own seal of the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal("ALASTRIA"), ""},
		{"not a seal of the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, &x509util.ELSIName{OrganizationIdentifier: "VATES-B00000000", CommonName: "VATFR-123"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.cfg.Beneficiary(tc.cert, tc.subject)
			if tc.want == "" {
				if !errors.Is(err, ErrNotACededSeal) {
					t.Fatalf("got %+v, %v; want ErrNotACededSeal", b, err)
				}
				return
			}
			if err != nil || b.OrganizationIdentifier != tc.want {
				t.Fatalf("got %+v, %v; want %s", b, err, tc.want)
			}
		})
	}
}

func TestBeneficiarySubject(t *testing.T) {
	holder := &x509util.ELSIName{
		OrganizationIdentifier: "VATES-G87936159", SerialNumber: "G87936159", Organization: "ALASTRIA",
		OrganizationalUnit: "ISBE", StreetAddress: "Calle 1", Locality: "Madrid", PostalCode: "28001", Province: "Madrid",
		Country: "ES", CommonName: "VATFR-123 onboarding ISBE", EmailAddress: "seal@alastria.example",
	}
	before := *holder
	b, err := ParseCommonName(holder.CommonName)
	if err != nil {
		t.Fatal(err)
	}
	got := b.Subject(holder)
	want := x509util.ELSIName{OrganizationIdentifier: "VATFR-123", SerialNumber: "VATFR-123", Country: "FR", CommonName: "VATFR-123 onboarding ISBE"}
	if *got != want {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
	if *holder != before {
		t.Fatalf("the subject of the seal was modified: %+v", *holder)
	}
	// Stable across renewals and distinct per beneficiary
	other, _ := ParseCommonName("NTRNL-12345678 onboarding ISBE")
	if *b.Subject(holder) != want || other.Subject(holder).SerialNumber == got.SerialNumber {
		t.Fatalf("principal not stable or not distinct")
	}
}
