package models

import (
	"crypto/x509"
	"errors"
	"time"

	"github.com/alastria/isbe-onboarding/internal/util/x509util"
)

// ErrCertificateNotAuthorized marks a certificate that has neither the identifiers required by ISBE
// nor a manual approval. The user sees a generic message; the details stay in the server logs.
var ErrCertificateNotAuthorized = errors.New("certificate not authorized")

// CertificateData represents certificate information for exchange between services
type CertificateData struct {
	EIDASCertificate bool   `json:"eidas_certificate"`
	ManuallyApproved bool   `json:"manually_approved,omitempty"` // Accepted through approved_certificates, never implies EIDASCertificate
	CededSeal        bool   `json:"ceded_seal,omitempty"`        // A seal of the holder ceded to the organization of OrganizationID, named in the CN
	OrganizationID   string `json:"organization_identifier"`
	// Subject is the identity the certificate authenticates, processed from Certificate for
	// convenience. For a ceded seal it is the effective subject of the beneficiary (see
	// cededseal.Beneficiary.Subject), not the subject written in the certificate.
	Subject *x509util.ELSIName `json:"subject"`
	// Holder is, only for a ceded seal, the subject written in the certificate (the holder of the
	// seal, Alastria), unmodified. It is kept as evidence and never used as the identity.
	Holder          *x509util.ELSIName `json:"holder,omitempty"`
	Issuer          *x509util.ELSIName `json:"issuer"` // Already processed from Certificate for convenience
	ValidFrom       time.Time          `json:"valid_from"`
	ValidTo         time.Time          `json:"valid_to"`
	CertificateType string             `json:"certificate_type"` // "organizational" or "personal"
	Certificate     *x509.Certificate  `json:"certificate"`
	CertificateDER  string             `json:"certificate_der"`
}

// WithRegisteredOrganization returns the certificate data of a ceded seal with the name under
// which the beneficiary registered (the seal only has the holder's name), so that the tokens name
// the organization they identify. The certificate data is shared by the steps of the flow, so a
// copy is returned. Other certificates are returned as they are: their name comes from the
// certificate.
func (cd *CertificateData) WithRegisteredOrganization(name string) *CertificateData {
	if cd == nil || !cd.CededSeal || cd.Subject == nil {
		return cd
	}
	c := *cd
	subject := *cd.Subject
	subject.Organization = name
	c.Subject = &subject
	return &c
}
