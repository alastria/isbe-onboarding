package certauth

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

// The qcStatements of the DigitelTS sample seal (ISBECORE-568), copied as they are: semantics
// identifier for legal persons (0.4.0.194121.1.2), QcCompliance, QcRetentionPeriod of 15 years,
// QcType eseal and the PDS URLs. The key does not reside in a QSCD (no QcSSCD).
const digitelTSSealQCStatements = "3081C1301506082B06010505070B023009060704008BEC4901023008060604008E460101300B060604008E46010302010F3013060604008E4601063009060704008E46010602307C060604008E46010530723037163168747470733A2F2F706B692E6469676974656C74732E65732F7064732F4449474954454C54535F5044535F656E2E7064661302656E3037163168747470733A2F2F706B692E6469676974656C74732E65732F7064732F4449474954454C54535F5044535F65732E70646613026573"

var (
	oidQCStatements          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}
	oidDigitelTSSealPolicy   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 54225, 10, 2, 1}
	oidQCPLegal              = asn1.ObjectIdentifier{0, 4, 0, 194112, 1, 1}
	oidOrganizationIdentifer = asn1.ObjectIdentifier{2, 5, 4, 97}
)

// simulatedCA is a local CA for the tests. Its names say that it is a simulation: the seals it
// issues reproduce the profile of the DigitelTS seals but can never pass as real ones.
type simulatedCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newSimulatedCA(t *testing.T) *simulatedCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "SIMULATED QUALIFIED CA FOR TESTS (NOT A QTSP)", Organization: []string{"ISBE ONBOARDING TESTS"}, Country: []string{"ES"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &simulatedCA{cert: cert, key: key}
}

// cededSeal issues a seal with the profile of the DigitelTS sample (subject attributes, policies,
// qcStatements, key usages, CRL, AIA, two years of validity) issued to Alastria, with the given
// commonName. Every seal has a new key and serial number, as a renewal. It returns the chain as the
// reverse proxy (Caddy) sends it in the tls-client-certificate header: URL-encoded PEM of the leaf
// and the CA.
func (ca *simulatedCA) cededSeal(t *testing.T, commonName string) (header string, cert *x509.Certificate) {
	t.Helper()
	return ca.seal(t, pkix.Name{
		CommonName:         commonName,
		SerialNumber:       "G87936159",
		OrganizationalUnit: []string{"ISBE"},
		Organization:       []string{"ASOCIACION CONSORCIO RED ALASTRIA"},
		Country:            []string{"ES"},
		StreetAddress:      []string{"Calle de Alastria 1"},
		Locality:           []string{"Madrid"},
		PostalCode:         []string{"28001"},
		// UTF8String, as in the DigitelTS sample
		ExtraNames: []pkix.AttributeTypeAndValue{{Type: oidOrganizationIdentifer, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(sealHolder)}}},
	})
}

// ownSeal issues a seal with the same profile to an organization in its own name (not ceded)
func (ca *simulatedCA) ownSeal(t *testing.T, organization, organizationIdentifier, serialNumber string) (header string, cert *x509.Certificate) {
	t.Helper()
	return ca.seal(t, pkix.Name{
		CommonName:   organization,
		SerialNumber: serialNumber,
		Organization: []string{organization},
		Country:      []string{"ES"},
		ExtraNames:   []pkix.AttributeTypeAndValue{{Type: oidOrganizationIdentifer, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(organizationIdentifier)}}},
	})
}

// seal issues a certificate with the profile of the DigitelTS sample seal and the given subject
func (ca *simulatedCA) seal(t *testing.T, subject pkix.Name) (header string, cert *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072) // as the DigitelTS sample
	if err != nil {
		t.Fatal(err)
	}
	policies := make([]x509.OID, 0, 2)
	for _, p := range []asn1.ObjectIdentifier{oidDigitelTSSealPolicy, oidQCPLegal} {
		oid, err := x509.OIDFromInts(toUint64(p))
		if err != nil {
			t.Fatal(err)
		}
		policies = append(policies, oid)
	}
	skid := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))
	qcStatements, _ := hex.DecodeString(digitelTSSealQCStatements)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(2 * 365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageEmailProtection},
		Policies:              policies,
		SubjectKeyId:          skid[:],
		EmailAddresses:        []string{"seal@alastria.example"},
		CRLDistributionPoints: []string{"http://crl.simulated-ca.test/ca.crl"},
		OCSPServer:            []string{"http://ocsp.simulated-ca.test"},
		IssuingCertificateURL: []string{"http://pki.simulated-ca.test/ca.crt"},
		ExtraExtensions:       []pkix.Extension{{Id: oidQCStatements, Value: qcStatements}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var chain bytes.Buffer
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})
	return url.PathEscape(chain.String()), cert
}

func toUint64(oid asn1.ObjectIdentifier) []uint64 {
	u := make([]uint64, len(oid))
	for i, n := range oid {
		u[i] = uint64(n)
	}
	return u
}
