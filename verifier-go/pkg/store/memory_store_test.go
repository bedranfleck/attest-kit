package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestMemoryStoresFullLifecycle(t *testing.T) {
	ctx := context.Background()

	// SpentNonceStore: first consume succeeds, replay rejected, zero TTL clamped.
	nonces := store.NewMemorySpentNonceStore()
	ok, err := nonces.Consume(ctx, "ch-1", 0)
	if err != nil || !ok {
		t.Fatalf("first consume failed: ok=%v err=%v", ok, err)
	}
	ok2, err := nonces.Consume(ctx, "ch-1", time.Minute)
	if err != nil || ok2 {
		t.Fatalf("expected replay reject, got ok=%v err=%v", ok2, err)
	}

	// DeviceKeyStore: CreateKey, duplicate ErrKeyExists, GetKey, AdvanceCounter, UpdateReceipt, ClaimReceiptsDueForRefresh.
	ks := store.NewMemoryDeviceKeyStore()
	if _, err := ks.GetKey(ctx, "missing"); !errors.Is(err, store.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound, got %v", err)
	}
	if _, err := ks.AdvanceCounter(ctx, "missing", 1); !errors.Is(err, store.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound on AdvanceCounter, got %v", err)
	}
	if err := ks.UpdateReceipt(ctx, "missing", []byte("r"), 1, time.Now()); !errors.Is(err, store.ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound on UpdateReceipt, got %v", err)
	}

	now := time.Now().UTC()
	if err := ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:                "k1",
		Provider:             verdict.ProviderIOSAppAttest,
		AppID:                "TEAM.com.example.app",
		Environment:          verdict.EnvProduction,
		ReceiptCMS:           []byte("cms-1"),
		ReceiptNextRefreshAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("CreateKey k1: %v", err)
	}
	if err := ks.CreateKey(ctx, &store.DeviceKey{KeyID: "k1"}); !errors.Is(err, store.ErrKeyExists) {
		t.Fatalf("expected ErrKeyExists, got %v", err)
	}
	// Revoked key and future-scheduled key should NOT be claimed.
	_ = ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:                "k-revoked",
		Provider:             verdict.ProviderIOSAppAttest,
		ReceiptCMS:           []byte("cms-rev"),
		Revoked:              true,
		ReceiptNextRefreshAt: now.Add(-time.Minute),
	})
	_ = ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:                "k-future",
		Provider:             verdict.ProviderIOSAppAttest,
		ReceiptCMS:           []byte("cms-fut"),
		ReceiptNextRefreshAt: now.Add(time.Hour),
	})

	claimed, err := ks.ClaimReceiptsDueForRefresh(ctx, now, 10*time.Minute, 0)
	if err != nil || len(claimed) != 1 || claimed[0].KeyID != "k1" {
		t.Fatalf("expected only k1 claimed, got %+v err=%v", claimed, err)
	}
	// Second immediate claim should return 0 because lease moved ReceiptNextRefreshAt forward.
	claimedAgain, err := ks.ClaimReceiptsDueForRefresh(ctx, now, 10*time.Minute, 10)
	if err != nil || len(claimedAgain) != 0 {
		t.Fatalf("expected 0 claimed while leased, got %+v err=%v", claimedAgain, err)
	}

	if err := ks.UpdateReceipt(ctx, "k1", []byte("cms-2"), 3, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("UpdateReceipt: %v", err)
	}
	got, err := ks.GetKey(ctx, "k1")
	if err != nil || string(got.ReceiptCMS) != "cms-2" || got.RiskMetric != 3 {
		t.Fatalf("unexpected updated key: %+v err=%v", got, err)
	}

	if acc, err := ks.AdvanceCounter(ctx, "k1", 1); err != nil || !acc {
		t.Fatalf("AdvanceCounter(1): acc=%v err=%v", acc, err)
	}
	if acc, err := ks.AdvanceCounter(ctx, "k1", 1); err != nil || acc {
		t.Fatalf("expected replay reject on counter 1: acc=%v err=%v", acc, err)
	}
}
