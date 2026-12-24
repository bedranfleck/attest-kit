package canonical_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/canonical"
)

type goldenFile struct {
	Version               string `json:"version"`
	AttestChallengeVector struct {
		Nonce                   string `json:"nonce"`
		AttestInput             string `json:"attest_input"`
		ClientDataHashHex       string `json:"client_data_hash_hex"`
		ClientDataHashBase64URL string `json:"client_data_hash_base64url"`
	} `json:"attest_challenge_vector"`
	RequestVectors []struct {
		Name  string `json:"name"`
		Input struct {
			Method            string `json:"method"`
			Host              string `json:"host"`
			RawPathAndQuery   string `json:"raw_path_and_query"`
			ContentType       string `json:"content_type"`
			BodyUTF8          string `json:"body_utf8"`
			Authorization     string `json:"authorization"`
			BindAuthorization bool   `json:"bind_authorization"`
			ChallengeID       string `json:"challenge_id"`
			Nonce             string `json:"nonce"`
			Timestamp         string `json:"timestamp"`
			Provider          string `json:"provider"`
			KeyID             string `json:"key_id"`
		} `json:"input"`
		Expected struct {
			BodySHA256Hex        string `json:"body_sha256_hex"`
			AuthSHA256Hex        string `json:"auth_sha256_hex"`
			CanonicalString      string `json:"canonical_string"`
			RequestHashHex       string `json:"request_hash_hex"`
			RequestHashBase64URL string `json:"request_hash_base64url"`
		} `json:"expected"`
	} `json:"request_vectors"`
}

func TestGoldenVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "spec", "vectors", "canonical-signing.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf goldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	// Verify /v1/attest challenge hash vector
	attHash, err := canonical.AttestClientDataHash(gf.AttestChallengeVector.Nonce)
	if err != nil {
		t.Fatalf("AttestClientDataHash: %v", err)
	}
	if got := hex.EncodeToString(attHash[:]); got != gf.AttestChallengeVector.ClientDataHashHex {
		t.Errorf("attest hash hex mismatch: got %s want %s", got, gf.AttestChallengeVector.ClientDataHashHex)
	}
	if got := base64.RawURLEncoding.EncodeToString(attHash[:]); got != gf.AttestChallengeVector.ClientDataHashBase64URL {
		t.Errorf("attest hash b64url mismatch: got %s want %s", got, gf.AttestChallengeVector.ClientDataHashBase64URL)
	}

	for _, vec := range gf.RequestVectors {
		t.Run(vec.Name, func(t *testing.T) {
			out, err := canonical.Build(canonical.RequestInput{
				Method:            vec.Input.Method,
				Host:              vec.Input.Host,
				RawPathAndQuery:   vec.Input.RawPathAndQuery,
				ContentType:       vec.Input.ContentType,
				RawBody:           []byte(vec.Input.BodyUTF8),
				Authorization:     vec.Input.Authorization,
				BindAuthorization: vec.Input.BindAuthorization,
				ChallengeID:       vec.Input.ChallengeID,
				Nonce:             vec.Input.Nonce,
				Timestamp:         vec.Input.Timestamp,
				Provider:          vec.Input.Provider,
				KeyID:             vec.Input.KeyID,
			})
			if err != nil {
				t.Fatalf("Build failed: %v", err)
			}
			if out.BodySHA256Hex != vec.Expected.BodySHA256Hex {
				t.Errorf("body hash mismatch: got %s want %s", out.BodySHA256Hex, vec.Expected.BodySHA256Hex)
			}
			if out.AuthSHA256Hex != vec.Expected.AuthSHA256Hex {
				t.Errorf("auth hash mismatch: got %s want %s", out.AuthSHA256Hex, vec.Expected.AuthSHA256Hex)
			}
			if out.CanonicalString != vec.Expected.CanonicalString {
				t.Errorf("canonical string mismatch:\ngot:\n%q\nwant:\n%q", out.CanonicalString, vec.Expected.CanonicalString)
			}
			if out.RequestHashHex() != vec.Expected.RequestHashHex {
				t.Errorf("request hash hex mismatch: got %s want %s", out.RequestHashHex(), vec.Expected.RequestHashHex)
			}
			if out.RequestHashBase64URL() != vec.Expected.RequestHashBase64URL {
				t.Errorf("request hash b64url mismatch: got %s want %s", out.RequestHashBase64URL(), vec.Expected.RequestHashBase64URL)
			}
		})
	}
}

func TestValidateRequestPath(t *testing.T) {
	badPaths := []string{
		"",
		"relative/path",
		"/v1/../v1/transfers",
		"/v1/./transfers",
		"/v1//transfers",
		"/v1/items/foo%2Fbar",
		"/v1/items/foo%2fbar",
		"/v1/%2e%2e/secret",
		"/v1/back\\slash",
		"/v1/line\nbreak",
	}
	for _, p := range badPaths {
		if err := canonical.ValidateRequestPath(p); err == nil {
			t.Errorf("expected ValidateRequestPath(%q) to fail", p)
		}
	}

	goodPaths := []string{
		"/",
		"/v1/transfers/tx-42?currency=BRL",
		"/v1/items/hello%20world?next=%2Fhome",
		"/v1/profile?",
	}
	for _, p := range goodPaths {
		if err := canonical.ValidateRequestPath(p); err != nil {
			t.Errorf("expected ValidateRequestPath(%q) to pass, got %v", p, err)
		}
	}
}

func TestBuildRejectsControlCharsAndMissingAuth(t *testing.T) {
	_, err := canonical.Build(canonical.RequestInput{
		Method:          "POST",
		Host:            "api.example.com",
		RawPathAndQuery: "/v1/transfers",
		ChallengeID:     "v1.a.b\ninjected",
		Nonce:           "nonce",
		Provider:        "ios_app_attest",
	})
	if err == nil {
		t.Fatal("expected control character injection to fail")
	}

	_, err = canonical.Build(canonical.RequestInput{
		Method:            "POST",
		Host:              "api.example.com",
		RawPathAndQuery:   "/v1/transfers",
		BindAuthorization: true,
		Authorization:     "",
		ChallengeID:       "v1.a.b",
		Nonce:             "nonce",
		Provider:          "ios_app_attest",
	})
	if err == nil {
		t.Fatal("expected bind_authorization without Authorization header to fail")
	}
}
