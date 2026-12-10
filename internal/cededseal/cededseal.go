// Package cededseal recognises the qualified electronic seals that a holder organization (Alastria)
// obtains in its own name and cedes to another organization (the beneficiary), so that a company
// without an eIDAS certificate of its own, typically a foreign one, can register in ISBE.
//
// A ceded seal is issued to the holder: its organizationIdentifier is the holder's one. The
// beneficiary is identified only by the commonName (CN) of the seal, which carries the identifier
// of the beneficiary in the ETSI EN 319 412-1 §5.1.4 format, optionally followed by the text
// "onboarding ISBE", for example:
//
//	VATFR-12345678901 onboarding ISBE
//	NTRNL-12345678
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
	"unicode/utf8"

	"github.com/alastria/isbe-onboarding/internal/orgid"
	"github.com/alastria/isbe-onboarding/internal/util/x509util"
)

// MaxCommonNameLength is the maximum length of the CN of a ceded seal, in characters
const MaxCommonNameLength = 128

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
	// OrganizationIdentifier in the ETSI EN 319 412-1 format, with the prefix in upper case
	OrganizationIdentifier string
	// Country is the ISO 3166-1 alpha-2 code of the identifier (as used in VAT numbers: "EL" for Greece)
	Country string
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
	if b.OrganizationIdentifier == orgid.NormalizeOrganizationIdentifier(c.HolderOrganizationIdentifier, "") {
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

// commonNameFormat is the identifier of the beneficiary, optionally followed by "onboarding ISBE"
// (with an optional " - " in between), in any case
var commonNameFormat = regexp.MustCompile(`(?i)^(\S+)(?:\s+(?:-\s+)?onboarding\s+isbe)?$`)

// Identifier formats of ETSI EN 319 412-1 §5.1.4 accepted for a beneficiary. LEI is not accepted:
// its country code (XG) does not name the country of the organization.
var (
	typedIdentifier    = regexp.MustCompile(`^(?i:(VAT|NTR|PSD))([A-Za-z]{2})-([A-Za-z0-9][A-Za-z0-9./-]*)$`)
	nationalIdentifier = regexp.MustCompile(`^([A-Za-z]{2}):[A-Za-z0-9]+-([A-Za-z0-9][A-Za-z0-9./-]*)$`)
)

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
	m := commonNameFormat.FindStringSubmatch(cn)
	if m == nil {
		return Beneficiary{}, fmt.Errorf("%w: commonName %q is not '<identifier> onboarding ISBE'", ErrNotACededSeal, cn)
	}
	id := m[1]

	var country string
	if t := typedIdentifier.FindStringSubmatch(id); t != nil {
		country = t[2]
	} else if n := nationalIdentifier.FindStringSubmatch(id); n != nil {
		country = n[1]
	} else {
		return Beneficiary{}, fmt.Errorf("%w: %q is not an organization identifier (VATxx-, NTRxx-, PSDxx- or xx:scheme-)", ErrNotACededSeal, id)
	}

	return Beneficiary{
		OrganizationIdentifier: orgid.NormalizeOrganizationIdentifier(id, ""),
		Country:                strings.ToUpper(country),
	}, nil
}
