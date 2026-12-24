package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
	"github.com/bedranfleck/attest-kit/verifier-go/pkg/verdict"
)

func TestAdvanceWindow32EdgeCases(t *testing.T) {
	ctx := context.Background()
	ks := store.NewMemoryDeviceKeyStore()

	if err := ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:    "k1",
		Provider: verdict.ProviderIOSAppAttest,
	}); err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	// Duplicate CreateKey must fail with ErrKeyExists (INSERT-only).
	if err := ks.CreateKey(ctx, &store.DeviceKey{KeyID: "k1"}); !errors.Is(err, store.ErrKeyExists) {
		t.Fatalf("expected ErrKeyExists, got %v", err)
	}

	// signCount == 0 must always be rejected on assertions.
	if ok, err := ks.AdvanceCounter(ctx, "k1", 0); err != nil || ok {
		t.Fatalf("expected count=0 to be rejected; ok=%v err=%v", ok, err)
	}

	// Concurrent out-of-order arrivals: 6 arrives before 5, then 4, then duplicate 5.
	for _, tc := range []struct {
		count uint32
		want  bool
	}{
		{6, true},
		{5, true},
		{4, true},
		{5, false}, // replay
		{6, false}, // replay
		{7, true},
		{1, true},   // offset = 6 < 32
		{1, false},  // replay
		{100, true}, // forward jump > 32 always accepted, resets bitmap
		{68, false}, // offset = 32 -> outside 32-slot window
		{69, true},  // offset = 31 -> edge of window
		{69, false}, // replay
	} {
		got, err := ks.AdvanceCounter(ctx, "k1", tc.count)
		if err != nil {
			t.Fatalf("AdvanceCounter(%d): %v", tc.count, err)
		}
		if got != tc.want {
			t.Errorf("AdvanceCounter(%d) = %v, want %v", tc.count, got, tc.want)
		}
	}
}

func TestMemorySpentNonceAndReceiptLeases(t *testing.T) {
	ctx := context.Background()
	ns := store.NewMemorySpentNonceStore()

	ok, err := ns.Consume(ctx, "ch_1", time.Minute)
	if err != nil || !ok {
		t.Fatalf("first consume failed: ok=%v err=%v", ok, err)
	}
	ok, err = ns.Consume(ctx, "ch_1", time.Minute)
	if err != nil || ok {
		t.Fatalf("second consume should be rejected: ok=%v err=%v", ok, err)
	}

	ks := store.NewMemoryDeviceKeyStore()
	now := time.Now().UTC()
	_ = ks.CreateKey(ctx, &store.DeviceKey{
		KeyID:                "ios1",
		Provider:             verdict.ProviderIOSAppAttest,
		ReceiptCMS:           []byte("cms"),
		ReceiptNextRefreshAt: now.Add(-time.Minute),
	})
	claimed, err := ks.ClaimReceiptsDueForRefresh(ctx, now, 10*time.Minute, 5)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("expected 1 claimed receipt, got %d err=%v", len(claimed), err)
	}
	// Immediate second claim must return 0 due to lease.
	claimed2, err := ks.ClaimReceiptsDueForRefresh(ctx, now, 10*time.Minute, 5)
	if err != nil || len(claimed2) != 0 {
		t.Fatalf("expected 0 leased receipts, got %d err=%v", len(claimed2), err)
	}
}
