package store

import (
	"context"
	"slices"
	"sync"
	"time"
)

// AdvanceWindow32 applies the normative 32-slot sliding counter window algorithm.
// Exported so SQL/Redis adapters and tests share identical edge-case semantics.
func AdvanceWindow32(highest, bitmap, count uint32) (newHighest, newBitmap uint32, accepted bool) {
	if count == 0 {
		return highest, bitmap, false
	}
	if highest == 0 {
		return count, 1, true
	}
	if count > highest {
		delta := count - highest
		if delta >= 32 {
			return count, 1, true
		}
		return count, (bitmap << delta) | 1, true
	}
	offset := highest - count
	if offset >= 32 {
		return highest, bitmap, false
	}
	mask := uint32(1) << offset
	if (bitmap & mask) != 0 {
		return highest, bitmap, false
	}
	return highest, bitmap | mask, true
}

// MemorySpentNonceStore is a thread-safe in-memory SpentNonceStore for dev, CI, and single-node use.
type MemorySpentNonceStore struct {
	mu    sync.Mutex
	spent map[string]time.Time
	now   func() time.Time
}

// NewMemorySpentNonceStore creates an in-memory spent-nonce store.
func NewMemorySpentNonceStore() *MemorySpentNonceStore {
	return &MemorySpentNonceStore{
		spent: make(map[string]time.Time),
		now:   time.Now,
	}
}

// Consume atomically claims challengeID if unseen or previously expired.
func (m *MemorySpentNonceStore) Consume(_ context.Context, challengeID string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now()
	// Opportunistic sweep when map grows.
	if len(m.spent) > 4096 {
		for k, exp := range m.spent {
			if !exp.After(now) {
				delete(m.spent, k)
			}
		}
	}
	if exp, exists := m.spent[challengeID]; exists && exp.After(now) {
		return false, nil
	}
	if ttl <= 0 {
		ttl = time.Second
	}
	m.spent[challengeID] = now.Add(ttl)
	return true, nil
}

// MemoryDeviceKeyStore is a thread-safe in-memory DeviceKeyStore for dev, CI, and tests.
type MemoryDeviceKeyStore struct {
	mu   sync.RWMutex
	keys map[string]*DeviceKey
	now  func() time.Time
}

// NewMemoryDeviceKeyStore creates an in-memory device key store.
func NewMemoryDeviceKeyStore() *MemoryDeviceKeyStore {
	return &MemoryDeviceKeyStore{
		keys: make(map[string]*DeviceKey),
		now:  time.Now,
	}
}

func cloneKey(k *DeviceKey) *DeviceKey {
	if k == nil {
		return nil
	}
	cp := *k
	cp.PublicKeyPKIX = slices.Clone(k.PublicKeyPKIX)
	cp.CertSerials = slices.Clone(k.CertSerials)
	cp.ReceiptCMS = slices.Clone(k.ReceiptCMS)
	return &cp
}

// CreateKey enforces INSERT-only registration, returning ErrKeyExists on duplicate KeyID.
func (m *MemoryDeviceKeyStore) CreateKey(_ context.Context, key *DeviceKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.keys[key.KeyID]; exists {
		return ErrKeyExists
	}
	cp := cloneKey(key)
	now := m.now().UTC()
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	m.keys[cp.KeyID] = cp
	return nil
}

// GetKey retrieves a cloned copy of the registered DeviceKey.
func (m *MemoryDeviceKeyStore) GetKey(_ context.Context, keyID string) (*DeviceKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	k, ok := m.keys[keyID]
	if !ok {
		return nil, ErrKeyNotFound
	}
	return cloneKey(k), nil
}

// AdvanceCounter atomically updates the 32-slot sliding assertion counter window.
func (m *MemoryDeviceKeyStore) AdvanceCounter(_ context.Context, keyID string, count uint32) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.keys[keyID]
	if !ok {
		return false, ErrKeyNotFound
	}
	newHighest, newBitmap, okAdvance := AdvanceWindow32(k.SignCount, k.SeenBitmap, count)
	if !okAdvance {
		return false, nil
	}
	k.SignCount = newHighest
	k.SeenBitmap = newBitmap
	k.UpdatedAt = m.now().UTC()
	return true, nil
}

// UpdateReceipt stores a validated refreshed Apple receipt and risk metric.
func (m *MemoryDeviceKeyStore) UpdateReceipt(_ context.Context, keyID string, receiptCMS []byte, riskMetric int, nextRefresh time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	k, ok := m.keys[keyID]
	if !ok {
		return ErrKeyNotFound
	}
	k.ReceiptCMS = slices.Clone(receiptCMS)
	k.RiskMetric = riskMetric
	k.ReceiptNextRefreshAt = nextRefresh.UTC()
	k.UpdatedAt = m.now().UTC()
	return nil
}

// ClaimReceiptsDueForRefresh leases up to limit keys with receipts due for refresh.
func (m *MemoryDeviceKeyStore) ClaimReceiptsDueForRefresh(_ context.Context, now time.Time, leaseDuration time.Duration, limit int) ([]*DeviceKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if limit <= 0 {
		limit = 10
	}
	out := make([]*DeviceKey, 0, limit)
	for _, k := range m.keys {
		if len(out) >= limit {
			break
		}
		if len(k.ReceiptCMS) == 0 || k.Revoked {
			continue
		}
		if !k.ReceiptNextRefreshAt.IsZero() && k.ReceiptNextRefreshAt.After(now) {
			continue
		}
		k.ReceiptNextRefreshAt = now.Add(leaseDuration).UTC()
		out = append(out, cloneKey(k))
	}
	return out, nil
}
