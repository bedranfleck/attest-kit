package androidkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRevocationStatusURL is Google's official Android Key Attestation revocation list.
	DefaultRevocationStatusURL = "https://android.googleapis.com/attestation/status"
	// DefaultMaxStaleTTL prevents a brief Google CDN blip from causing a 100% outage.
	DefaultMaxStaleTTL = 24 * time.Hour
	// DefaultCacheMaxAge is used if Cache-Control omits max-age.
	DefaultCacheMaxAge = 1 * time.Hour
)

// RevocationChecker checks whether any certificate serial in a chain is revoked/suspended.
// Serials MUST be lowercase hex without leading zeros (big.Int.Text(16)).
type RevocationChecker interface {
	IsRevoked(ctx context.Context, serials []string) (revoked bool, revokedSerial string, reason string, err error)
	CacheAge() time.Duration
}

// StaticRevocationList is a deterministic in-memory RevocationChecker for tests and offline setups.
type StaticRevocationList struct {
	Entries map[string]string // lowercase hex serial (no leading zeros) -> status/reason
}

// IsRevoked checks serials against the static map.
func (s *StaticRevocationList) IsRevoked(_ context.Context, serials []string) (bool, string, string, error) {
	for _, ser := range serials {
		norm := strings.TrimLeft(strings.ToLower(ser), "0")
		if norm == "" {
			norm = "0"
		}
		if reason, ok := s.Entries[norm]; ok {
			return true, norm, reason, nil
		}
	}
	return false, "", "", nil
}

// CacheAge always returns 0 for static revocation lists.
func (s *StaticRevocationList) CacheAge() time.Duration { return 0 }

type googleStatusDoc struct {
	Entries map[string]struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	} `json:"entries"`
}

// SWRRevocationCache fetches Google's attestation revocation list with stale-while-revalidate,
// singleflight deduplication, 50% max-age background refresh, and a configurable max_stale_ttl
// before failing closed.
type SWRRevocationCache struct {
	url         string
	httpClient  *http.Client
	maxStaleTTL time.Duration
	now         func() time.Time

	mu          sync.RWMutex
	entries     map[string]string
	fetchedAt   time.Time
	freshUntil  time.Time
	refreshing  bool
	refreshDone chan struct{}
}

// NewSWRRevocationCache creates a stale-while-revalidate revocation cache.
func NewSWRRevocationCache(statusURL string, maxStaleTTL time.Duration, client *http.Client) *SWRRevocationCache {
	if statusURL == "" {
		statusURL = DefaultRevocationStatusURL
	}
	if maxStaleTTL <= 0 {
		maxStaleTTL = DefaultMaxStaleTTL
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &SWRRevocationCache{
		url:         statusURL,
		httpClient:  client,
		maxStaleTTL: maxStaleTTL,
		now:         time.Now,
		entries:     make(map[string]string),
	}
}

// CacheAge returns the age of the cached revocation list (or -1 if never fetched).
func (c *SWRRevocationCache) CacheAge() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.fetchedAt.IsZero() {
		return -1
	}
	return c.now().Sub(c.fetchedAt)
}

// IsRevoked verifies that none of serials appear in the cached revocation list.
func (c *SWRRevocationCache) IsRevoked(ctx context.Context, serials []string) (bool, string, string, error) {
	if err := c.ensureLoaded(ctx); err != nil {
		return false, "", "", err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, ser := range serials {
		norm := strings.TrimLeft(strings.ToLower(ser), "0")
		if norm == "" {
			norm = "0"
		}
		if reason, ok := c.entries[norm]; ok {
			return true, norm, reason, nil
		}
	}
	return false, "", "", nil
}

func (c *SWRRevocationCache) ensureLoaded(ctx context.Context) error {
	now := c.now()

	c.mu.RLock()
	fetchedAt := c.fetchedAt
	freshUntil := c.freshUntil
	refreshing := c.refreshing
	doneCh := c.refreshDone
	c.mu.RUnlock()

	if !fetchedAt.IsZero() {
		// Within 50% of fresh window -> serve immediately.
		halfway := fetchedAt.Add(freshUntil.Sub(fetchedAt) / 2)
		if now.Before(halfway) {
			return nil
		}
		// Past 50% fresh window but still within maxStaleTTL -> serve stale and trigger background refresh.
		if now.Before(freshUntil.Add(c.maxStaleTTL)) {
			if !refreshing {
				go func() {
					bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = c.refresh(bgCtx)
				}()
			}
			return nil
		}
	}

	// Cold start or past maxStaleTTL -> wait for synchronous singleflight refresh.
	if refreshing && doneCh != nil {
		select {
		case <-doneCh:
			return c.ensureLoadedAfterWait()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return c.refresh(ctx)
}

func (c *SWRRevocationCache) ensureLoadedAfterWait() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.fetchedAt.IsZero() || c.now().After(c.freshUntil.Add(c.maxStaleTTL)) {
		return errors.New("android revocation list cache expired and refresh failed")
	}
	return nil
}

func (c *SWRRevocationCache) refresh(ctx context.Context) error {
	c.mu.Lock()
	if c.refreshing {
		ch := c.refreshDone
		c.mu.Unlock()
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.refreshing = true
	done := make(chan struct{})
	c.refreshDone = done
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.refreshing = false
		close(done)
		c.refreshDone = nil
		c.mu.Unlock()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch android revocation status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("android revocation status returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	var doc googleStatusDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse android revocation status JSON: %w", err)
	}

	nextEntries := make(map[string]string, len(doc.Entries))
	for ser, info := range doc.Entries {
		norm := strings.TrimLeft(strings.ToLower(strings.TrimSpace(ser)), "0")
		if norm == "" {
			norm = "0"
		}
		status := strings.ToUpper(info.Status)
		if status == "REVOKED" || status == "SUSPENDED" {
			nextEntries[norm] = status + ":" + info.Reason
		}
	}

	maxAge := parseMaxAge(resp.Header.Get("Cache-Control"))
	now := c.now()

	c.mu.Lock()
	c.entries = nextEntries
	c.fetchedAt = now
	c.freshUntil = now.Add(maxAge)
	c.mu.Unlock()
	return nil
}

func parseMaxAge(cc string) time.Duration {
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		if strings.HasPrefix(part, "max-age=") {
			secs, err := strconv.Atoi(strings.TrimPrefix(part, "max-age="))
			if err == nil && secs > 0 {
				return time.Duration(secs) * time.Second
			}
		}
	}
	return DefaultCacheMaxAge
}
