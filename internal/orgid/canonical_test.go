package orgid

import (
	"errors"
	"testing"
)

func TestCanonical(t *testing.T) {
	cases := []struct {
		in, want string // want empty: rejected
	}{
		// Examples of the ceded seal requirement; VAT numbers get a letter after the hyphen
		{"VATES-B90000006", "VATES-B90000006"},
		{"VATFR-12345678901", "VATFR-FR12345678901"},
		{"VATDE-123456789", "VATDE-DE123456789"},
		{"NTRNL-12345678", "NTRNL-12345678"},
		{"NL:KVK-12345678", "NL:KVK-12345678"},
		// Other spellings of the same organizations
		{"vates-b90000006", "VATES-B90000006"},
		{"VATES-ESB90000006", "VATES-B90000006"},
		{"  vates-esb90000006 ", "VATES-B90000006"},
		{"VATES-B-90000006", "VATES-B90000006"},
		{"VATES-B.900.000.06", "VATES-B90000006"},
		{"ES:VAT-B90000006", "VATES-B90000006"},
		{"es:vat-esb90000006", "VATES-B90000006"},
		{"VATFR-FR12345678901", "VATFR-FR12345678901"},
		{"vatde-de123456789", "VATDE-DE123456789"},
		{"VATNL-123456789B01", "VATNL-NL123456789B01"},
		{"VATAT-ATU12345678", "VATAT-U12345678"},
		{"VATEL-123456789", "VATEL-EL123456789"},
		{"VATGR-123456789", "VATEL-EL123456789"}, // Greece is EL in the EU VAT system
		{"ntrnl-12345678", "NTRNL-12345678"},
		{"nl:KVK-12345678", "NL:KVK-12345678"},
		{"NL:NTR-12345678", "NTRNL-12345678"},
		// Official numbers are accepted as they are, whatever their format
		{"VATES-12345678J", "VATES-12345678J"},          // Spain keeps its form          // the wildcard test certificate
		{"VATFR-FR123456789", "VATFR-FR123456789"},      // FR are the check characters, not a prefix
		{"VATES-B9000000", "VATES-B9000000"},            // does not fit the Spanish format: kept
		{"VATDE-DE12345678", "VATDE-DE12345678"},        // nor with nor without DE: kept as written
		{"VATFR-12345678901X", "VATFR-FR12345678901X"},  //
		{"VATCH-CHE-123.456.789", "VATCH-CHE123456789"}, // no known format: separators removed, CHE kept
		{"VATNO-NO123456789MVA", "VATNO-NO123456789MVA"},
		{"VATBR-12345678000190", "VATBR-BR12345678000190"},
		{"VATXI-123456789", "VATXI-XI123456789"}, // Northern Ireland
		{"VATIE-1+23456A", "VATIE-IE1+23456A"},   // former Irish format
		{"NTRDE-HRB123456", "NTRDE-HRB123456"},
		{"NTRNL-KVK-12345678", "NTRNL-KVK-12345678"},         // register numbers keep their hyphens
		{"PSDBE-NBB-0123.456.789", "PSDBE-NBB-0123.456.789"}, //
		{"NTRFR-abc123", "NTRFR-abc123"},                     // and their case
		{"NTRUS-0001234567", "NTRUS-0001234567"},
		// Rejected: guessing would be needed, or impossible characters
		{"", ""},
		{"B90000006", ""},                  // no scheme nor country
		{"FR12345678901", ""},              // a VAT number without the ETSI prefix
		{"LEIXG-5493001KJTIIGC8Y1R12", ""}, // XG is not a country
		{"NL:LEI-5493001KJTIIGC8Y1R12", ""},
		{"VATXX-123456789", ""}, // not a country
		{"VATUK-123456789", ""}, // not an ISO 3166-1 code
		{"NTREL-12345678", ""},  // EL is only a VAT prefix
		{"NTREU-12345678", ""},
		{"XYZFR-123", ""}, // unknown identity type
		{"VATES-B 90000006", ""},
		{"VATES--", ""},
		{"VATES-B9000/0006", ""},
		{"NTRNL-", ""},
		{"NTRNL--123", ""},
		{"NTRNL-12345678;DROP", ""},
		{"NTRIT-MI/1234567", ""}, // "/" breaks the URL paths of TMF, Management and the portal
		{"VATÉS-B90000006", ""},  // non-ASCII
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := Canonical(tc.in)
			if tc.want == "" {
				if !errors.Is(err, ErrNotCanonicalizable) {
					t.Fatalf("Canonical(%q) = %+v, %v; want ErrNotCanonicalizable", tc.in, got, err)
				}
				return
			}
			if err != nil || got.Value != tc.want {
				t.Fatalf("Canonical(%q) = %+v, %v; want %s", tc.in, got, err, tc.want)
			}
			// Idempotent
			if again, err := Canonical(got.Value); err != nil || again != got {
				t.Fatalf("not idempotent: Canonical(%q) = %+v, %v", got.Value, again, err)
			}
			// The ordinary flow keeps the canonical identifier as it is
			if n := NormalizeOrganizationIdentifier(got.Value, "ES"); n != got.Value {
				t.Fatalf("NormalizeOrganizationIdentifier(%q) = %q", got.Value, n)
			}
		})
	}
}

func TestCanonicalParts(t *testing.T) {
	got, err := Canonical("vatfr-FR12345678901")
	if want := (Identifier{Value: "VATFR-FR12345678901", Type: "VAT", Country: "FR", Number: "FR12345678901"}); err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
	got, err = Canonical("nl:KVK-12345678")
	if want := (Identifier{Value: "NL:KVK-12345678", Country: "NL", Scheme: "KVK", Number: "12345678"}); err != nil || got != want {
		t.Fatalf("got %+v, %v; want %+v", got, err, want)
	}
}

func FuzzCanonical(f *testing.F) {
	for _, s := range []string{"VATES-ESB90000006", "VATFR-FR12345678901", "NL:KVK-1", "NTRNL-KVK-1", "vatat-atu12345678"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Canonical(in)
		if err != nil {
			return
		}
		again, err := Canonical(got.Value)
		if err != nil || again != got {
			t.Fatalf("not idempotent: %q -> %+v -> %+v, %v", in, got, again, err)
		}
		if NormalizeOrganizationIdentifier(got.Value, "") != got.Value {
			t.Fatalf("not stable in the ordinary flow: %q", got.Value)
		}
	})
}
