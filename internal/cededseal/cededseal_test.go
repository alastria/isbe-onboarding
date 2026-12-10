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

// cn returns the CN of a seal ceded to the organization id, as DigitelTS writes it
func cn(id string) string { return "123456789 JEAN DUPONT (R: " + id + ")" }

func TestParseCommonName(t *testing.T) {
	cases := []struct {
		cn          string
		wantID      string
		wantCountry string // empty: rejected
	}{
		// The examples of the format
		{"12345678Z JUAN GARCIA LOPEZ (R: VATES-B90000006)", "VATES-B90000006", "ES"},
		{"123456789 JEAN DUPONT (R: VATFR-12345678901)", "VATFR-FR12345678901", "FR"},
		{"123456789 JAN DE VRIES (R: VATNL-NL123456789B01)", "VATNL-NL123456789B01", "NL"},
		{cn("NTRDE-HRB123456"), "NTRDE-HRB123456", "DE"},
		{cn("NTRGB-ISBELAB0001"), "NTRGB-ISBELAB0001", "GB"},
		{cn("NL:KVK-A12345678"), "NL:KVK-A12345678", "NL"},
		// Other schemes, spellings and spacing
		{cn("VATFR-FR12345678901"), "VATFR-FR12345678901", "FR"},
		{cn("PSDBE-NBB0123.456.789"), "PSDBE-NBB0123.456.789", "BE"},
		{cn("VATEL-123456789"), "VATEL-EL123456789", "EL"},
		{cn("vatde-DE123456789"), "VATDE-DE123456789", "DE"},
		{cn("VATES-ESB90000006"), "VATES-B90000006", "ES"},
		// International numbers are accepted as written, with a letter after the hyphen
		{cn("ES:VAT-B90000006"), "VATES-B90000006", "ES"},
		{cn("VATGR-123456789"), "VATEL-EL123456789", "EL"},
		{cn("VATCH-CHE-123.456.789"), "VATCH-CHE123456789", "CH"},
		{cn("VATBR-12345678000190"), "VATBR-BR12345678000190", "BR"},
		{cn("VATES-B9000000"), "VATES-B9000000", "ES"},
		{"  123456789   JEAN   DUPONT  (r:VATFR-12345678901 ) ", "VATFR-FR12345678901", "FR"},
		{"X1234567L MARÍA PEÑA (R: VATES-B90000006)", "VATES-B90000006", "ES"},
		// Rejected
		{"", "", ""},
		{"ACME SARL", "", ""},                                       // the name of the company, as in the DigitelTS sample
		{"VATFR-12345678901", "", ""},                               // the identifier alone
		{"VATFR-12345678901 onboarding ISBE", "", ""},               // no "(R: ...)"
		{"(R: VATFR-12345678901)", "", ""},                          // no representative
		{"123456789 (R: VATFR-12345678901)", "", ""},                // no name
		{"JEAN DUPONT (R: VATFR-12345678901) extra", "", ""},        // "(R: ...)" not at the end
		{"1 A (R: VATES-B90000006) (R: VATFR-12345678901)", "", ""}, // two organizations
		{"1 A (B) (R: VATFR-12345678901)", "", ""},                  // parentheses in the representative
		// No letter right after a single hyphen: the DID signer would reject it
		{cn("NTRNL-12345678"), "", ""},
		{cn("NL:KVK-12345678"), "", ""},
		{cn("NTRNL-KVK-12345678"), "", ""},
		{cn("PSDBE-NBB-0123.456.789"), "", ""},
		{cn("VATES-12345678Z"), "", ""},                  // NIF of a natural person
		{cn(""), "", ""},                                 // empty identifier
		{cn("VATFR 12345678901"), "", ""},                // spaces in the identifier
		{cn("12345678901"), "", ""},                      // bare national identifier: no country
		{cn("B90000006"), "", ""},                        // bare NIF: the C=ES of the seal is not used
		{cn("FR12345678901"), "", ""},                    // VAT number without the ETSI prefix
		{cn("LEIXG-5493001KJTIIGC8Y1R12"), "", ""},       // LEI: XG is not a country
		{cn("VATF1-123"), "", ""},                        // bad country code
		{cn("XYZFR-123"), "", ""},                        // unknown identity type
		{cn("VATFR-123;DROP"), "", ""},                   // unexpected characters
		{"1 A\tB (R: VATFR-12345678901)", "", ""},        // control characters
		{cn("NTRFR-" + strings.Repeat("1", 40)), "", ""}, // longer than 64 characters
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

// The person is informative: kept as written, never as an identifier
func TestParseCommonNameRepresentative(t *testing.T) {
	b, err := ParseCommonName("  12345678Z   JUAN  GARCIA LOPEZ (R: VATES-B90000006)")
	if err != nil || b.RepresentativeNumber != "12345678Z" || b.RepresentativeName != "JUAN GARCIA LOPEZ" {
		t.Fatalf("got %+v, %v", b, err)
	}
}

func TestMaxLengthAccepted(t *testing.T) {
	prefix := "1 A (R: NTRFR-A"
	c := prefix + strings.Repeat("1", MaxCommonNameLength-len(prefix)-1) + ")"
	if _, err := ParseCommonName(c); err != nil || len(c) != MaxCommonNameLength {
		t.Fatalf("CN of %d characters rejected: %v", len(c), err)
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
		{"ceded seal", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal(cn("VATFR-12345678901")), "VATFR-FR12345678901"},
		{"ceded seal with the required policy", &Config{HolderOrganizationIdentifier: holder, PolicyOIDs: []string{policy.String()}}, &x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{other, policy}}, seal(cn("VATFR-12345678901")), "VATFR-FR12345678901"},
		{"ceded seal without the required policy", &Config{HolderOrganizationIdentifier: holder, PolicyOIDs: []string{policy.String()}}, &x509.Certificate{PolicyIdentifiers: []asn1.ObjectIdentifier{other}}, seal(cn("VATFR-12345678901")), ""},
		{"ceded seal to the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal(cn(holder)), ""},
		{"own seal of the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, seal("ALASTRIA"), ""},
		{"not a seal of the holder", &Config{HolderOrganizationIdentifier: holder}, &x509.Certificate{}, &x509util.ELSIName{OrganizationIdentifier: "VATES-B00000000", CommonName: cn("VATFR-12345678901")}, ""},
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
		Country: "ES", CommonName: cn("VATFR-12345678901"), EmailAddress: "seal@alastria.example",
	}
	before := *holder
	b, err := ParseCommonName(holder.CommonName)
	if err != nil {
		t.Fatal(err)
	}
	got := b.Subject(holder)
	want := x509util.ELSIName{OrganizationIdentifier: "VATFR-FR12345678901", SerialNumber: "VATFR-FR12345678901", Country: "FR", CommonName: cn("VATFR-12345678901")}
	if *got != want {
		t.Fatalf("got %+v, want %+v", *got, want)
	}
	if *holder != before {
		t.Fatalf("the subject of the seal was modified: %+v", *holder)
	}
	// Stable across renewals and distinct per beneficiary
	other, _ := ParseCommonName(cn("NTRDE-HRB123456"))
	if *b.Subject(holder) != want || other.Subject(holder).SerialNumber == got.SerialNumber {
		t.Fatalf("principal not stable or not distinct")
	}
}
