// Package canonical implements the normative AttestKit v1 byte-level canonical
// signing and request-target validation rules defined in spec/canonical-signing.md.
package canonical

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	// VersionPrefix is the domain separator for Mode A per-request canonical strings.
	VersionPrefix = "attestkit-v1"
	// AttestPrefix is the domain separator for /v1/attest challenge hashes.
	AttestPrefix = "attestkit-v1-attest"
)

var (
	// ErrInvalidControlChar is returned when any canonical field contains CR, LF, or NUL.
	ErrInvalidControlChar = errors.New("canonical field contains forbidden control character")
	// ErrInvalidPath is returned when a request URI fails path safety validation.
	ErrInvalidPath = errors.New("request URI failed safety validation")
	// ErrMissingField is returned when a mandatory canonical field is empty.
	ErrMissingField = errors.New("mandatory canonical field is empty")
)

// RequestInput captures all fields entering the Mode A canonical signing string.
type RequestInput struct {
	Method            string
	Host              string
	RawPathAndQuery   string
	ContentType       string
	RawBody           []byte
	Authorization     string
	BindAuthorization bool
	ChallengeID       string
	Nonce             string
	Timestamp         string
	Provider          string
	KeyID             string
}

// Output holds the derived canonical string and digests.
type Output struct {
	CanonicalString string
	BodySHA256Hex   string
	AuthSHA256Hex   string
	RequestHash     [32]byte
}

// RequestHashBase64URL returns the unpadded base64url encoding of RequestHash (used by Play Integrity).
func (o Output) RequestHashBase64URL() string {
	return base64.RawURLEncoding.EncodeToString(o.RequestHash[:])
}

// RequestHashHex returns the lowercase hex encoding of RequestHash.
func (o Output) RequestHashHex() string {
	return hex.EncodeToString(o.RequestHash[:])
}

// AttestClientDataHash computes SHA256("attestkit-v1-attest\n" + nonceB64URL).
func AttestClientDataHash(nonceB64URL string) ([32]byte, error) {
	if nonceB64URL == "" {
		return [32]byte{}, fmt.Errorf("%w: nonce", ErrMissingField)
	}
	if hasForbiddenControl(nonceB64URL) {
		return [32]byte{}, fmt.Errorf("%w: nonce", ErrInvalidControlChar)
	}
	input := AttestPrefix + "\n" + nonceB64URL
	return sha256.Sum256([]byte(input)), nil
}

// Build constructs the exact AttestKit v1 canonical signing string and SHA-256 request hash.
func Build(in RequestInput) (Output, error) {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	host := NormalizeHost(in.Host)
	rawURI := in.RawPathAndQuery
	mediaType := strings.ToLower(strings.TrimSpace(in.ContentType))

	if method == "" {
		return Output{}, fmt.Errorf("%w: method", ErrMissingField)
	}
	if host == "" {
		return Output{}, fmt.Errorf("%w: host", ErrMissingField)
	}
	if rawURI == "" || !strings.HasPrefix(rawURI, "/") {
		return Output{}, fmt.Errorf("%w: raw_path_and_query must start with '/'", ErrInvalidPath)
	}
	if in.ChallengeID == "" {
		return Output{}, fmt.Errorf("%w: challenge_id", ErrMissingField)
	}
	if in.Nonce == "" {
		return Output{}, fmt.Errorf("%w: nonce", ErrMissingField)
	}
	if in.Provider == "" {
		return Output{}, fmt.Errorf("%w: provider", ErrMissingField)
	}

	fields := []struct {
		name string
		val  string
	}{
		{"method", method},
		{"host", host},
		{"raw_path_and_query", rawURI},
		{"content_type", mediaType},
		{"challenge_id", in.ChallengeID},
		{"nonce", in.Nonce},
		{"timestamp", in.Timestamp},
		{"provider", in.Provider},
		{"key_id", in.KeyID},
	}
	for _, f := range fields {
		if hasForbiddenControl(f.val) {
			return Output{}, fmt.Errorf("%w: %s", ErrInvalidControlChar, f.name)
		}
	}

	bodySum := sha256.Sum256(in.RawBody)
	bodyHex := hex.EncodeToString(bodySum[:])

	authHex := ""
	if in.BindAuthorization {
		if in.Authorization == "" {
			return Output{}, fmt.Errorf("%w: authorization required when bind_authorization=true", ErrMissingField)
		}
		if hasForbiddenControl(in.Authorization) {
			return Output{}, fmt.Errorf("%w: authorization", ErrInvalidControlChar)
		}
		authSum := sha256.Sum256([]byte(in.Authorization))
		authHex = hex.EncodeToString(authSum[:])
	}

	var b strings.Builder
	b.Grow(256)
	b.WriteString(VersionPrefix)
	b.WriteByte('\n')
	b.WriteString(method)
	b.WriteByte('\n')
	b.WriteString(host)
	b.WriteByte('\n')
	b.WriteString(rawURI)
	b.WriteByte('\n')
	b.WriteString(mediaType)
	b.WriteByte('\n')
	b.WriteString(bodyHex)
	b.WriteByte('\n')
	b.WriteString(authHex)
	b.WriteByte('\n')
	b.WriteString(in.ChallengeID)
	b.WriteByte('\n')
	b.WriteString(in.Nonce)
	b.WriteByte('\n')
	b.WriteString(in.Timestamp)
	b.WriteByte('\n')
	b.WriteString(in.Provider)
	b.WriteByte('\n')
	b.WriteString(in.KeyID)

	canonicalStr := b.String()
	reqHash := sha256.Sum256([]byte(canonicalStr))

	return Output{
		CanonicalString: canonicalStr,
		BodySHA256Hex:   bodyHex,
		AuthSHA256Hex:   authHex,
		RequestHash:     reqHash,
	}, nil
}

// NormalizeHost lowercases host and strips default HTTP/HTTPS ports (:80, :443).
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasSuffix(h, ":443") {
		h = strings.TrimSuffix(h, ":443")
	} else if strings.HasSuffix(h, ":80") {
		h = strings.TrimSuffix(h, ":80")
	}
	return h
}

// RawRequestTarget extracts the exact wire request-target from an *http.Request.
// It uses r.RequestURI (never r.URL.Path) and optionally trusts proxy original-URI
// headers or restores a per-route stripped prefix.
func RawRequestTarget(r *http.Request, trustProxyHeaders bool, pathPrefix string) string {
	target := ""
	if trustProxyHeaders {
		if v := r.Header.Get("X-Envoy-Original-Path"); v != "" {
			target = v
		} else if v := r.Header.Get("X-Original-URI"); v != "" {
			target = v
		}
	}
	if target == "" {
		target = r.RequestURI
	}
	if target == "" && r.URL != nil {
		target = r.URL.RequestURI()
	}
	// Strip scheme+authority if an HTTP proxy sent an absolute-form request-target.
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if idx := strings.Index(target[8:], "/"); idx >= 0 {
			target = target[8+idx:]
		}
	}
	if pathPrefix != "" {
		prefix := "/" + strings.Trim(pathPrefix, "/")
		if !strings.HasPrefix(target, prefix) {
			target = prefix + target
		}
	}
	return target
}

// ValidateRequestPath rejects dot-segments (..), empty segments (//), and encoded
// slashes (%2f / %2F) in the path portion of rawURI to prevent policy-matcher bypasses.
func ValidateRequestPath(rawURI string) error {
	if rawURI == "" || !strings.HasPrefix(rawURI, "/") {
		return fmt.Errorf("%w: must start with '/'", ErrInvalidPath)
	}
	if hasForbiddenControl(rawURI) {
		return ErrInvalidControlChar
	}
	pathPart := rawURI
	if qIdx := strings.IndexByte(rawURI, '?'); qIdx >= 0 {
		pathPart = rawURI[:qIdx]
	}
	if strings.Contains(pathPart, "//") {
		return fmt.Errorf("%w: empty path segment '//'", ErrInvalidPath)
	}
	lowerPath := strings.ToLower(pathPart)
	if strings.Contains(lowerPath, "%2f") || strings.Contains(lowerPath, "%5c") || strings.Contains(pathPart, "\\") {
		return fmt.Errorf("%w: encoded slash or backslash in path", ErrInvalidPath)
	}
	for _, seg := range strings.Split(pathPart, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot-segment %q in path", ErrInvalidPath, seg)
		}
		lowerSeg := strings.ToLower(seg)
		if lowerSeg == "%2e" || lowerSeg == "%2e%2e" || lowerSeg == ".%2e" || lowerSeg == "%2e." {
			return fmt.Errorf("%w: encoded dot-segment in path", ErrInvalidPath)
		}
	}
	return nil
}

// PathOnly extracts the raw path portion before '?' from rawURI.
func PathOnly(rawURI string) string {
	if qIdx := strings.IndexByte(rawURI, '?'); qIdx >= 0 {
		return rawURI[:qIdx]
	}
	return rawURI
}

func hasForbiddenControl(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\r', '\n', 0:
			return true
		}
	}
	return false
}
