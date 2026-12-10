// Package cededseal recognises the qualified electronic seals that a holder organization (Alastria)
// obtains in its own name and cedes to another organization (the beneficiary), so that a company
// without an eIDAS certificate of its own, typically a foreign one, can register in ISBE.
//
// A ceded seal is issued to the holder: its organizationIdentifier is the holder's one. The
// beneficiary is identified only by the commonName (CN) of the seal, which names the person who
// represents the beneficiary followed by the canonical identifier of the beneficiary in the
// ETSI EN 319 412-1 §5.1.4 format, as in the CN of the certificates of representatives:
//
//	<identification number> <NAME SURNAMES> (R: <organization identifier>)
//
//	12345678Z JUAN GARCIA LOPEZ (R: VATES-B90000006)
//	123456789 JEAN DUPONT (R: VATFR-12345678901)
//	123456789 JAN DE VRIES (R: VATNL-NL123456789B01)
//
// Only the identifier in "(R: ...)" identifies the beneficiary. It must carry its ETSI prefix
// (VATxx-, NTRxx-, PSDxx- or xx:scheme-), which states both its scheme and its country, and it is
// turned into its canonical form with orgid.Canonical, so that every accepted spelling of the same
// organization gives the same identifier everywhere. The official number is accepted as the QTSP
// writes it, whatever its format; only a value without an ETSI prefix (B90000006), whose scheme and
// country would have to be guessed, or with impossible characters is rejected. The identifier must
// also have a single "-" followed by a letter, as the DID signer requires: VAT numbers that begin
// with a digit are written with their country prefix (VATFR-FR12345678901), and NTR, PSD and
// national scheme identifiers without a letter (NTRNL-12345678) are rejected. The
// person is informative only: its number states no scheme nor country, so it never becomes an
// identifier; its name only prefills the name of the representative in the contract form.
//
// Any certificate of the holder that does not identify a natural person (no givenName nor surname)
// is taken as a seal of the holder, and must then be a valid ceded seal: a seal of the holder with
// a CN that does not name a beneficiary is rejected instead of being accepted as the holder itself.
// Certificates of the holder that identify a natural person (its legal representatives) follow the
// normal flow.
package cededseal

import (
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/alastria/isbe-onboarding/internal/orgid"
	"github.com/alastria/isbe-onboarding/internal/util/x509util"
)

// MaxCommonNameLength is the maximum length of the CN of a ceded seal, in characters: the upper
// bound of commonName in RFC 5280 (ub-common-name)
const MaxCommonNameLength = 64

// ErrNotACededSeal marks a seal of the holder that does not name a valid beneficiary
var ErrNotACededSeal = errors.New("not a valid ceded seal")

// Config identifies the ceded seals. The zero value disables them.
type Config struct {
	// HolderOrganizationIdentifier is the organizationIdentifier of the holder of the seals
	// (e.g. "VATES-G87936159"). Empty disables ceded seals.
	HolderOrganizationIdentifier string

	// PolicyOIDs optionally restricts the ceded seals to the certificates with one of these
	// certificate policies (e.g. a policy of the QTSP specific to ceded seals). Empty: any policy.
	PolicyOIDs []string
}

// Enabled reports whether ceded seals are recognised
func (c *Config) Enabled() bool {
	return c != nil && strings.TrimSpace(c.HolderOrganizationIdentifier) != ""
}

// IsHolderSeal reports whether the certificate subject is a seal of the holder: it has the
// organizationIdentifier of the holder and does not identify a natural person.
func (c *Config) IsHolderSeal(subject *x509util.ELSIName) bool {
	if !c.Enabled() || subject == nil {
		return false
	}
	holder := orgid.NormalizeOrganizationIdentifier(c.HolderOrganizationIdentifier, "")
	return orgid.NormalizeOrganizationIdentifier(subject.OrganizationIdentifier, "") == holder &&
		strings.TrimSpace(subject.GivenName) == "" && strings.TrimSpace(subject.Surname) == ""
}

// Beneficiary is the organization to which a seal has been ceded
type Beneficiary struct {
	// OrganizationIdentifier is the canonical identifier of the beneficiary (see orgid.Canonical)
	OrganizationIdentifier string
	// Country is the ISO 3166-1 alpha-2 code of the identifier (as used in VAT numbers: "EL" for Greece)
	Country string

	// RepresentativeNumber and RepresentativeName are the person named before "(R: ...)", as
	// written in the CN. They are informative only and never identify anybody: the number states
	// no scheme nor country.
	RepresentativeNumber string
	RepresentativeName   string
}

// Beneficiary checks a seal of the holder (see IsHolderSeal) and returns the organization it has
// been ceded to. Any error wraps ErrNotACededSeal.
func (c *Config) Beneficiary(cert *x509.Certificate, subject *x509util.ELSIName) (Beneficiary, error) {
	if !c.IsHolderSeal(subject) {
		return Beneficiary{}, fmt.Errorf("%w: not a seal of the holder", ErrNotACededSeal)
	}
	if len(c.PolicyOIDs) > 0 && !hasPolicy(cert, c.PolicyOIDs) {
		return Beneficiary{}, fmt.Errorf("%w: none of the certificate policies %v", ErrNotACededSeal, c.PolicyOIDs)
	}
	b, err := ParseCommonName(subject.CommonName)
	if err != nil {
		return Beneficiary{}, err
	}
	if strings.EqualFold(b.OrganizationIdentifier, orgid.NormalizeOrganizationIdentifier(c.HolderOrganizationIdentifier, "")) {
		return Beneficiary{}, fmt.Errorf("%w: the beneficiary is the holder", ErrNotACededSeal)
	}
	return b, nil
}

// Subject returns the effective subject of a ceded seal: the beneficiary acting through the seal.
// It is built from scratch, never by editing the subject of the seal, so that no attribute of the
// holder (its name, its NIF in serialNumber, its address, its unit, its email) can leak into the
// registration, the contract or the tokens of the beneficiary. The subject of the seal itself is
// kept apart as evidence (models.CertificateData.Holder) and is not modified.
//
// A seal identifies a legal person, not a natural person: there is no givenName nor surname, and
// none is made up. As with any other seal, the principal (serialNumber, which becomes the
// user_identifier and the mandatee id of the tokens) is the organization itself, here the
// identifier of the beneficiary in the ETSI EN 319 412-1 format. It is deterministic (it comes from
// the CN), stable across renewals of the seal, unique per beneficiary and namespaced: the legal
// person prefixes (VAT, NTR, PSD, xx:) cannot match the identifier of a natural person (IDC, PAS,
// PNO, TIN, ... or a bare national number). The organization name is not in the seal: CertAuth
// adds the registered one.
func (b Beneficiary) Subject(seal *x509util.ELSIName) *x509util.ELSIName {
	s := &x509util.ELSIName{
		OrganizationIdentifier: b.OrganizationIdentifier,
		SerialNumber:           b.OrganizationIdentifier,
		Country:                b.Country,
	}
	if seal != nil {
		s.CommonName = seal.CommonName
	}
	return s
}

func hasPolicy(cert *x509.Certificate, oids []string) bool {
	if cert == nil {
		return false
	}
	for _, p := range cert.PolicyIdentifiers {
		if slices.Contains(oids, p.String()) {
			return true
		}
	}
	return false
}

// commonNameFormat is "<identification number> <NAME SURNAMES> (R: <organization identifier>)".
// The representative cannot contain parentheses, so "(R: ...)" can only appear once, at the end.
var commonNameFormat = regexp.MustCompile(`^(\S+)\s+([^()]*[^()\s])\s+\([Rr]:\s*([^()\s]+)\s*\)$`)

// ParseCommonName returns the beneficiary named in the CN of a ceded seal. Any error wraps
// ErrNotACededSeal.
func ParseCommonName(cn string) (Beneficiary, error) {
	cn = strings.TrimSpace(cn)
	if cn == "" {
		return Beneficiary{}, fmt.Errorf("%w: empty commonName", ErrNotACededSeal)
	}
	if utf8.RuneCountInString(cn) > MaxCommonNameLength {
		return Beneficiary{}, fmt.Errorf("%w: commonName longer than %d characters", ErrNotACededSeal, MaxCommonNameLength)
	}
	if strings.ContainsFunc(cn, unicode.IsControl) {
		return Beneficiary{}, fmt.Errorf("%w: commonName with control characters", ErrNotACededSeal)
	}
	m := commonNameFormat.FindStringSubmatch(cn)
	if m == nil {
		return Beneficiary{}, fmt.Errorf("%w: commonName %q is not '<number> <NAME> (R: <organization identifier>)'", ErrNotACededSeal, cn)
	}
	// The identifier must state its scheme and its country: nothing is taken from the seal itself
	// (its C=ES is the holder's), nothing is guessed, and the result is the canonical form that the
	// registration, the contract, the tokens, the DID and the TMF organization all derive from.
	id, err := orgid.Canonical(m[3])
	if err != nil {
		return Beneficiary{}, fmt.Errorf("%w: %w", ErrNotACededSeal, err)
	}
	if err := checkLetterAfterHyphen(id.Value); err != nil {
		return Beneficiary{}, err
	}
	return Beneficiary{
		OrganizationIdentifier: id.Value,
		Country:                id.Country,
		RepresentativeNumber:   m[1],
		RepresentativeName:     strings.Join(strings.Fields(m[2]), " "),
	}, nil
}

// checkLetterAfterHyphen checks that the identifier has a single "-" followed by a letter, as the
// DID signer (isbe-identity-did-signer) requires: the organization could register but not create
// its DID otherwise. VAT numbers are always written that way (orgid.Canonical), except the Spanish
// NIF of a natural person, which the signer rejects on purpose. NTR, PSD and national scheme
// numbers cannot get a letter without making one up, so they are rejected until the signer
// accepts them, unless they already have one (NTRDE-HRB123456).
func checkLetterAfterHyphen(id string) error {
	_, number, _ := strings.Cut(id, "-")
	if strings.Count(id, "-") != 1 || number == "" || !('A' <= number[0] && number[0] <= 'Z' || 'a' <= number[0] && number[0] <= 'z') {
		return fmt.Errorf("%w: %q must have a single '-' followed by a letter, as the DID signer requires", ErrNotACededSeal, id)
	}
	return nil
}
