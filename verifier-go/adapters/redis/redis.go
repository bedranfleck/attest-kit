// Package redisstore implements store.SpentNonceStore backed by atomic Redis SETNX.
// By design, Redis is ONLY used for short-lived spent-nonce tracking — durable device
// keys belong in Postgres (adapters/postgres) so cache eviction can never trigger a
// fleet-wide Apple App Attest key-churn storm.
package redisstore

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/bedranfleck/attest-kit/verifier-go/pkg/store"
)

var _ store.SpentNonceStore = (*SpentNonceStore)(nil)

// SpentNonceStore records consumed challenge IDs via atomic SET NX EX.
type SpentNonceStore struct {
	client redis.UniversalClient
	prefix string
}

// NewSpentNonceStore creates a Redis-backed SpentNonceStore.
func NewSpentNonceStore(client redis.UniversalClient, keyPrefix string) (*SpentNonceStore, error) {
	if client == nil {
		return nil, errors.New("redis client is required")
	}
	if keyPrefix == "" {
		keyPrefix = "attestkit:spent:"
	}
	return &SpentNonceStore{
		client: client,
		prefix: keyPrefix,
	}, nil
}

// Consume atomically claims challengeID for ttl using SETNX.
// Returns true iff this call claimed the challenge for the first time.
func (s *SpentNonceStore) Consume(ctx context.Context, challengeID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = time.Second
	}
	return s.client.SetNX(ctx, s.prefix+challengeID, "1", ttl).Result()
}
