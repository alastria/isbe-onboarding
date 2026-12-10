package orgid

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/text/language"
)

// ErrNotCanonicalizable marks an identifier whose scheme or country cannot be determined without
// guessing, or that has characters an identifier cannot have. Such identifiers are rejected.
var ErrNotCanonicalizable = errors.New("organization identifier cannot be canonicalized")

// Identifier is an organization identifier in its canonical ETSI EN 319 412-1 §5.1.4 form
type Identifier struct {
	// Value is the canonical organizationIdentifier, e.g. "VATES-B90000006", "NTRNL-12345678" or
	// "NL:KVK-12345678". The DID (did:elsi:<Value>) and the TMF id
	// (urn:ngsi-ld:organization:did:elsi:<Value>) are always derived from it.
	Value string
	// Type is the identity type reference: "VAT", "NTR" or "PSD"; empty for a national scheme
	Type string
	// Country is the country code of the prefix, in upper case ("EL" for Greek VAT numbers)
	Country string
	// Scheme is the national scheme reference of an "xx:scheme-" identifier ("KVK"); otherwise empty
	Scheme string
	// Number is the part after the prefix ("B90000006")
	Number string
}

var (
	// typedForm is "VAT|NTR|PSD" + country + "-" + identifier. LEI is not accepted: its country
	// code (XG) does not name a country.
	typedForm = regexp.MustCompile(`^(?i:(VAT|NTR|PSD))([A-Za-z]{2})-(.+)$`)
	// nationalForm is country + ":" + national scheme reference + "-" + identifier
	nationalForm = regexp.MustCompile(`^([A-Za-z]{2}):([A-Za-z0-9]+)-(.+)$`)
	// registerNumber is the identifier of an NTR, PSD or national scheme. Its case is kept: the
	// register defines it, and changing it could merge or split organizations. "/" is not accepted:
	// the identifier goes into URL paths (TMF, Management, portal).
	registerNumber = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	// vatNumber is a VAT number once its separators are removed (the "+" and "*" of the former
	// Irish format included)
	vatNumber = regexp.MustCompile(`^[A-Z0-9][A-Z0-9+*]*$`)
	// vatSeparators are written in some VAT numbers (CHE-123.456.789) but carry no information
	vatSeparators = strings.NewReplacer(".", "", "-", "")
)

// vatFormats are the formats of the national part of the VAT numbers (VIES, without the country
// prefix). They are only used to remove a repeated country prefix (VATFR-FR12345678901) when that
// is certain: a number that does not fit its format is accepted as it is, never rejected.
var vatFormats = map[string]*regexp.Regexp{
	"AT": regexp.MustCompile(`^U\d{8}$`),
	"BE": regexp.MustCompile(`^[01]\d{9}$`),
	"BG": regexp.MustCompile(`^\d{9,10}$`),
	"CY": regexp.MustCompile(`^\d{8}[A-Z]$`),
	"CZ": regexp.MustCompile(`^\d{8,10}$`),
	"DE": regexp.MustCompile(`^\d{9}$`),
	"DK": regexp.MustCompile(`^\d{8}$`),
	"EE": regexp.MustCompile(`^\d{9}$`),
	"EL": regexp.MustCompile(`^\d{9}$`),
	"ES": regexp.MustCompile(`^[A-Z0-9]\d{7}[A-Z0-9]$`),
	"FI": regexp.MustCompile(`^\d{8}$`),
	"FR": regexp.MustCompile(`^[A-HJ-NP-Z0-9]{2}\d{9}$`),
	"HR": regexp.MustCompile(`^\d{11}$`),
	"HU": regexp.MustCompile(`^\d{8}$`),
	"IE": regexp.MustCompile(`^\d[A-Z0-9+*]\d{5}[A-Z]{1,2}$`),
	"IT": regexp.MustCompile(`^\d{11}$`),
	"LT": regexp.MustCompile(`^(?:\d{9}|\d{12})$`),
	"LU": regexp.MustCompile(`^\d{8}$`),
	"LV": regexp.MustCompile(`^\d{11}$`),
	"MT": regexp.MustCompile(`^\d{8}$`),
	"NL": regexp.MustCompile(`^\d{9}B\d{2}$`),
	"PL": regexp.MustCompile(`^\d{10}$`),
	"PT": regexp.MustCompile(`^\d{9}$`),
	"RO": regexp.MustCompile(`^\d{2,10}$`),
	"SE": regexp.MustCompile(`^\d{12}$`),
	"SI": regexp.MustCompile(`^\d{8}$`),
	"SK": regexp.MustCompile(`^\d{10}$`),
	"XI": regexp.MustCompile(`^(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})$`),
	"GB": regexp.MustCompile(`^(?:\d{9}|\d{12}|GD\d{3}|HA\d{3})$`),
}

// Canonical returns the canonical form of an organization identifier that states its scheme and
// its country explicitly, with an ETSI EN 319 412-1 §5.1.4 semantic prefix:
//
//	VATES-B90000006, vates-esb90000006, VATES-B-90000006 -> VATES-B90000006
//	VATFR-12345678901, VATFR-FR12345678901               -> VATFR-FR12345678901
//	VATDE-123456789, vatde-DE123456789                   -> VATDE-DE123456789
//	VATAT-U12345678, VATAT-ATU12345678                   -> VATAT-U12345678
//	VATCH-CHE-123.456.789                                -> VATCH-CHE123456789
//	VATGR-123456789                                      -> VATEL-EL123456789
//	ES:VAT-B90000006                                     -> VATES-B90000006
//	NTRNL-12345678                                       -> NTRNL-12345678
//	nl:KVK-12345678                                      -> NL:KVK-12345678
//
// It accepts any number a QTSP may write: the number is the official one, and it is never
// validated against a national format nor rewritten to satisfy another component. It only
// normalizes what carries no information (case of the prefix and of VAT numbers, separators in VAT
// numbers, a repeated country prefix that is certainly one, the national scheme spelling of an
// ETSI type, GR for Greek VAT numbers), so that every spelling of an organization gives one value,
// and writes VAT numbers that begin with a digit with their country prefix (see canonicalVAT).
//
// It rejects only what cannot be known without guessing: a value without an ETSI prefix
// ("B90000006", "FR12345678901"), whose scheme and country are unknown (the country is never taken
// from anywhere else), a country code that is not a country (XX, EU, LEI's XG), and characters
// that an identifier cannot have (spaces, "/", ";", non-ASCII).
//
// The result is deterministic and idempotent, and for any accepted value
// NormalizeOrganizationIdentifier(result) == result, so an organization gets the same identifier
// here as when it registers with an ordinary certificate whose organizationIdentifier is canonical.
// Any error wraps ErrNotCanonicalizable.
func Canonical(id string) (Identifier, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Identifier{}, fmt.Errorf("%w: empty identifier", ErrNotCanonicalizable)
	}
	if strings.ContainsFunc(id, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return Identifier{}, fmt.Errorf("%w: %q has spaces, control or non-ASCII characters", ErrNotCanonicalizable, id)
	}

	if m := typedForm.FindStringSubmatch(id); m != nil {
		typ, country, number := strings.ToUpper(m[1]), strings.ToUpper(m[2]), m[3]
		if typ == "VAT" {
			return canonicalVAT(country, number)
		}
		if err := checkCountry(country, false); err != nil {
			return Identifier{}, err
		}
		if !registerNumber.MatchString(number) {
			return Identifier{}, fmt.Errorf("%w: %q has characters an identifier cannot have", ErrNotCanonicalizable, id)
		}
		return Identifier{Value: typ + country + "-" + number, Type: typ, Country: country, Number: number}, nil
	}

	if m := nationalForm.FindStringSubmatch(id); m != nil {
		country, scheme, number := strings.ToUpper(m[1]), m[2], m[3]
		switch strings.ToUpper(scheme) {
		case "VAT", "NTR", "PSD":
			// An ETSI type written as a national scheme: the same organization as VATES-...
			return Canonical(strings.ToUpper(scheme) + country + "-" + number)
		case "LEI":
			return Identifier{}, fmt.Errorf("%w: LEI identifiers do not name a country", ErrNotCanonicalizable)
		}
		if err := checkCountry(country, false); err != nil {
			return Identifier{}, err
		}
		if !registerNumber.MatchString(number) {
			return Identifier{}, fmt.Errorf("%w: %q has characters an identifier cannot have", ErrNotCanonicalizable, id)
		}
		return Identifier{Value: country + ":" + scheme + "-" + number, Country: country, Scheme: scheme, Number: number}, nil
	}

	return Identifier{}, fmt.Errorf("%w: %q has no ETSI EN 319 412-1 prefix stating its scheme and country (VATxx-, NTRxx-, PSDxx- or xx:scheme-)", ErrNotCanonicalizable, id)
}

// checkCountry checks that a country code is an ISO 3166-1 alpha-2 code of a country (not a
// reserved or user-assigned code such as XG, EU, UK or ZZ). VAT numbers also accept the prefixes of
// the EU VAT system that are not ISO codes: EL (Greece) and XI (Northern Ireland).
func checkCountry(country string, vat bool) error {
	if vat && (country == "EL" || country == "XI") {
		return nil
	}
	if r, err := language.ParseRegion(country); err == nil && r.IsCountry() && r.String() == country && country != "UK" {
		return nil
	}
	return fmt.Errorf("%w: %q is not a country code", ErrNotCanonicalizable, country)
}

// canonicalVAT returns the canonical VAT identifier: the country of the prefix (EL for Greece, as
// in the EU VAT system), then the VAT number in upper case and without separators, beginning with
// a letter. The national part is found first: a repeated country prefix is removed only for the
// countries with a known format, when the rest fits it and the whole number does not
// (VATFR-FR123456789 is kept: FR are its check characters; Swiss numbers begin with CHE, so for
// other countries nothing is removed). Then, if it begins with a digit, the country prefix is put
// back (VATFR-FR12345678901), except for Spain.
func canonicalVAT(country, number string) (Identifier, error) {
	if country == "GR" {
		country = "EL"
	}
	if err := checkCountry(country, true); err != nil {
		return Identifier{}, err
	}
	number = vatSeparators.Replace(strings.ToUpper(number))
	if !vatNumber.MatchString(number) {
		return Identifier{}, fmt.Errorf("%w: VAT number %q may only have letters and digits", ErrNotCanonicalizable, number)
	}
	if format, known := vatFormats[country]; known && !format.MatchString(number) {
		if rest, repeated := strings.CutPrefix(number, country); repeated && format.MatchString(rest) {
			number = rest
		}
	}
	// The DID signer (isbe-identity-did-signer) rejects identifiers with a digit after the hyphen.
	// A VAT number that begins with a digit is therefore written in full, with its country prefix,
	// as in VIES: an official form of the same number, not a letter made up. Spain keeps the form
	// of the existing registrations (VATES-B90000006); a Spanish number that begins with a digit is
	// the NIF of a natural person, which the signer rejects on purpose.
	if country != "ES" && number[0] >= '0' && number[0] <= '9' {
		number = country + number
	}
	return Identifier{Value: "VAT" + country + "-" + number, Type: "VAT", Country: country, Number: number}, nil
}
