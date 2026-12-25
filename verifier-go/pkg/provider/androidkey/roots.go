package androidkey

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

//go:embed roots/google_android_roots.pem
var GoogleAndroidRootsPEM []byte

// RootCertInfo summarizes an embedded Google Android Hardware Attestation trust anchor.
type RootCertInfo struct {
	Subject           string
	NotBefore         time.Time
	NotAfter          time.Time
	SHA256Fingerprint string
	SupportedByGoX509 bool
}

// DefaultGoogleRootPool returns a CertPool loaded with the embedded official Google
// Android Hardware Attestation + RKP root CAs from https://android.googleapis.com/attestation/root
// (RSA-4096 serial f92009e853b6b045 + ECDSA P-384 Key Attestation CA1 + any PQC roots supported by Go's x509).
func DefaultGoogleRootPool() (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	loaded := 0
	rest := GoogleAndroidRootsPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			// Skip future PQC root algorithms unsupported by current Go stdlib x509.
			continue
		}
		pool.AddCert(cert)
		loaded++
	}
	if loaded == 0 {
		return nil, fmt.Errorf("failed to load any embedded Google Android Hardware Attestation root CAs")
	}
	return pool, nil
}

// EmbeddedRootInfo parses and returns metadata for every PEM certificate in GoogleAndroidRootsPEM.
func EmbeddedRootInfo() ([]RootCertInfo, error) {
	var out []RootCertInfo
	rest := GoogleAndroidRootsPEM
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		fp := strings.ToUpper(hex.EncodeToString(sum[:]))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			out = append(out, RootCertInfo{
				Subject:           "(PQC / non-stdlib x509 root)",
				SHA256Fingerprint: fp,
				SupportedByGoX509: false,
			})
			continue
		}
		out = append(out, RootCertInfo{
			Subject:           cert.Subject.String(),
			NotBefore:         cert.NotBefore,
			NotAfter:          cert.NotAfter,
			SHA256Fingerprint: fp,
			SupportedByGoX509: true,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PEM blocks found in embedded google_android_roots.pem")
	}
	return out, nil
}
