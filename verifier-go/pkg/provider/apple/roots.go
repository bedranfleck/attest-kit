package apple

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

//go:embed roots/apple_app_attest_root.pem
var AppleAppAttestRootPEM []byte

//go:embed roots/apple_root_g3.pem
var AppleRootCAG3PEM []byte

// RootCertInfo summarizes an embedded trust anchor for diagnostics (`attestkit doctor`).
type RootCertInfo struct {
	Name              string
	Subject           string
	NotBefore         time.Time
	NotAfter          time.Time
	SHA256Fingerprint string
}

// DefaultAttestRootPool returns a CertPool containing the embedded official
// Apple App Attestation Root CA (valid 2020-2045).
func DefaultAttestRootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(AppleAppAttestRootPEM) {
		return nil, fmt.Errorf("failed to parse embedded Apple App Attestation Root CA")
	}
	return pool, nil
}

// DefaultReceiptRootPool returns a CertPool containing the embedded official
// Apple Root CA - G3 (valid 2014-2039) used to verify App Attest CMS receipts,
// plus Apple App Attestation Root CA.
func DefaultReceiptRootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(AppleRootCAG3PEM) {
		return nil, fmt.Errorf("failed to parse embedded Apple Root CA - G3")
	}
	pool.AppendCertsFromPEM(AppleAppAttestRootPEM)
	return pool, nil
}

// EmbeddedRootInfo parses and returns metadata for all embedded Apple trust anchors.
func EmbeddedRootInfo() ([]RootCertInfo, error) {
	sources := []struct {
		name string
		pem  []byte
	}{
		{"Apple App Attestation Root CA", AppleAppAttestRootPEM},
		{"Apple Root CA - G3 (Receipts)", AppleRootCAG3PEM},
	}
	out := make([]RootCertInfo, 0, len(sources))
	for _, s := range sources {
		block, _ := pem.Decode(s.pem)
		if block == nil {
			return nil, fmt.Errorf("failed to decode PEM for %s", s.name)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", s.name, err)
		}
		sum := sha256.Sum256(cert.Raw)
		out = append(out, RootCertInfo{
			Name:              s.name,
			Subject:           cert.Subject.String(),
			NotBefore:         cert.NotBefore,
			NotAfter:          cert.NotAfter,
			SHA256Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		})
	}
	return out, nil
}
