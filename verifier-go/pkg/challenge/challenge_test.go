package challenge_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/challenge"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestChallengeIssueRedeemAndReplay(t *testing.T) {
	ctx := context.Background()
	spent := store.NewMemorySpentNonceStore()
	secret := []byte("0123456789abcdef0123456789abcdef")

	mgr, err := challenge.NewManager(secret, 60*time.Second, spent)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	issued, err := mgr.Issue(challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "key-123")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Wrong purpose must fail before consumption.
	if _, err := mgr.VerifyAndConsume(ctx, issued.ChallengeID, issued.Nonce, challenge.PurposeAttest, verdict.ProviderIOSAppAttest, "key-123"); !errors.Is(err, challenge.ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for wrong purpose, got %v", err)
	}
	// Wrong key_id must fail before consumption.
	if _, err := mgr.VerifyAndConsume(ctx, issued.ChallengeID, issued.Nonce, challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "other-key"); !errors.Is(err, challenge.ErrBindingMismatch) {
		t.Fatalf("expected ErrBindingMismatch for wrong key_id, got %v", err)
	}

	// Valid redemption succeeds once.
	p, err := mgr.VerifyAndConsume(ctx, issued.ChallengeID, issued.Nonce, challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "key-123")
	if err != nil || p.KeyID != "key-123" {
		t.Fatalf("valid redemption failed: payload=%+v err=%v", p, err)
	}

	// Second redemption must fail with ErrReplayedChallenge.
	if _, err := mgr.VerifyAndConsume(ctx, issued.ChallengeID, issued.Nonce, challenge.PurposeAssert, verdict.ProviderIOSAppAttest, "key-123"); !errors.Is(err, challenge.ErrReplayedChallenge) {
		t.Fatalf("expected ErrReplayedChallenge on replay, got %v", err)
	}
}
