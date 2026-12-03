package oidc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type keyServer struct {
	keys       jose.JSONWebKeySet
	setHeaders func(h http.Header)
}

func (k *keyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if k.setHeaders != nil {
		k.setHeaders(w.Header())
	}
	if err := json.NewEncoder(w).Encode(k.keys); err != nil {
		panic(err)
	}
}

type signingKey struct {
	keyID string // optional
	priv  any
	pub   any
	alg   jose.SignatureAlgorithm
}

// sign creates a JWS using the private key from the provided payload.
func (s *signingKey) sign(t testing.TB, payload []byte) string {
	privKey := &jose.JSONWebKey{Key: s.priv, Algorithm: string(s.alg), KeyID: s.keyID}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: s.alg, Key: privKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	data, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (s *signingKey) jwk() jose.JSONWebKey {
	return jose.JSONWebKey{Key: s.pub, Use: "sig", Algorithm: string(s.alg), KeyID: s.keyID}
}

func newRSAKey(t testing.TB) *signingKey {
	priv, err := rsa.GenerateKey(rand.Reader, 1028)
	if err != nil {
		t.Fatal(err)
	}
	return &signingKey{"", priv, priv.Public(), jose.RS256}
}

func newECDSAKey(t *testing.T) *signingKey {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signingKey{"", priv, priv.Public(), jose.ES256}
}

func newEdDSAKey(t *testing.T) *signingKey {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signingKey{"", privateKey, publicKey, jose.EdDSA}
}

func TestRSAVerify(t *testing.T) {
	good := newRSAKey(t)
	bad := newRSAKey(t)

	testKeyVerify(t, good, bad, good)
}

func TestECDSAVerify(t *testing.T) {
	good := newECDSAKey(t)
	bad := newECDSAKey(t)
	testKeyVerify(t, good, bad, good)
}

func TestEdDSAVerify(t *testing.T) {
	good := newEdDSAKey(t)
	bad := newEdDSAKey(t)
	testKeyVerify(t, good, bad, good)
}

func TestMultipleKeysVerify(t *testing.T) {
	key1 := newRSAKey(t)
	key2 := newRSAKey(t)
	bad := newECDSAKey(t)

	key1.keyID = "key1"
	key2.keyID = "key2"
	bad.keyID = "key3"

	testKeyVerify(t, key2, bad, key1, key2)
}

func TestMismatchedKeyID(t *testing.T) {
	key1 := newRSAKey(t)
	key2 := newRSAKey(t)

	// shallow copy
	bad := new(signingKey)
	*bad = *key1

	// The bad key is a valid key this time, but has a different Key ID.
	// It shouldn't match key1 because of the mismatched ID, even though
	// it would confirm the signature just fine.
	bad.keyID = "key3"

	key1.keyID = "key1"
	key2.keyID = "key2"

	testKeyVerify(t, key2, bad, key1, key2)
}

func TestKeyVerifyContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	payload := []byte("a secret")

	good := newECDSAKey(t)
	jws, err := jose.ParseSignedCompact(good.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "{}")
	}))
	defer s.Close()

	rks := newRemoteKeySet(ctx, s.URL)

	cancel()

	// Ensure the token verifies.
	_, err = rks.verify(ctx, jws)
	if err == nil {
		t.Fatal("expected context canceled, got nil error")
	}

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected error to be %q got %q", context.Canceled, err)
	}
}

func testKeyVerify(t *testing.T, good, bad *signingKey, verification ...*signingKey) {
	ctx := t.Context()

	keySet := jose.JSONWebKeySet{}
	for _, v := range verification {
		keySet.Keys = append(keySet.Keys, v.jwk())
	}

	payload := []byte("a secret")

	jws, err := jose.ParseSignedCompact(good.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}
	badJWS, err := jose.ParseSignedCompact(bad.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}

	s := httptest.NewServer(&keyServer{keys: keySet})
	defer s.Close()

	rks := newRemoteKeySet(ctx, s.URL)

	// Ensure the token verifies.
	gotPayload, err := rks.verify(ctx, jws)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("expected payload %s got %s", payload, gotPayload)
	}

	// Ensure the token verifies from the cache.
	gotPayload, err = rks.verify(ctx, jws)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Errorf("expected payload %s got %s", payload, gotPayload)
	}

	// Ensure item signed by wrong token doesn't verify.
	if _, err := rks.verify(context.Background(), badJWS); err == nil {
		t.Errorf("incorrectly verified signature")
	}
}

func TestRotation(t *testing.T) {
	ctx := t.Context()

	key1 := newRSAKey(t)
	key2 := newRSAKey(t)

	key1.keyID = "key1"
	key2.keyID = "key2"

	payload := []byte("a secret")
	jws1, err := jose.ParseSignedCompact(key1.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}
	jws2, err := jose.ParseSignedCompact(key2.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}

	cacheForSeconds := 1200

	server := &keyServer{
		keys: jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{key1.jwk()},
		},
		setHeaders: func(h http.Header) {
			h.Set("Cache-Control", "max-age="+strconv.Itoa(cacheForSeconds))
		},
	}
	s := httptest.NewServer(server)
	defer s.Close()

	rks := newRemoteKeySet(ctx, s.URL)

	if _, err := rks.verify(ctx, jws1); err != nil {
		t.Errorf("failed to verify valid signature: %v", err)
	}
	if _, err := rks.verify(ctx, jws2); err == nil {
		t.Errorf("incorrectly verified signature")
	}

	// Add second key to public list.
	server.keys = jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{key1.jwk(), key2.jwk()},
	}

	if _, err := rks.verify(ctx, jws1); err != nil {
		t.Errorf("failed to verify valid signature: %v", err)
	}
	if _, err := rks.verify(ctx, jws2); err != nil {
		t.Errorf("failed to verify valid signature: %v", err)
	}

	// Kill server. Keys should still be cached.
	s.Close()

	if _, err := rks.verify(ctx, jws1); err != nil {
		t.Errorf("failed to verify valid signature: %v", err)
	}
	if _, err := rks.verify(ctx, jws2); err != nil {
		t.Errorf("failed to verify valid signature: %v", err)
	}
}

// TestRemoteKeySetRefreshCompletion checks that the cache and fetch state are
// updated before callers are notified.
//
//  1. Verify a key 0 token with an empty cache. The server pauses its response,
//     which contains only key 0.
//  2. Take the read lock, then release the response. The fetch can read the keys
//     but cannot take the write lock to update the cache.
//  3. Wait for TryRLock to fail. A waiting writer blocks new readers, proving
//     that the fetch has reached the cache-update lock.
//  4. Check that the completion channel is still open: callers must not be
//     notified while the cache update is blocked.
//  5. Release the lock and let the fetch finish. Key 0 is now cached. A key 1
//     token must trigger a second request because key 1 is absent. The server
//     returns only key 1, and verification must succeed immediately. Verifying
//     that token again uses the cache, keeping the request count at two.
//  6. Key 0 is now absent from both the cache and server. Two verifications
//     using key 0 must each fetch and fail, bringing the request count to four.
//
// Repeat with the first fetch returning an HTTP error, and check that canceling
// one caller leaves the shared fetch running.
func TestRemoteKeySetRefreshCompletion(t *testing.T) {
	for _, failRefresh := range []bool{false, true} {
		t.Run(fmt.Sprintf("failRefresh=%t", failRefresh), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			// Use two distinct key IDs to test rotation.
			var keys []*signingKey
			var tokens []string
			for i := range 2 {
				key := newECDSAKey(t)
				key.keyID = fmt.Sprintf("key%d", i)
				keys = append(keys, key)
				tokens = append(tokens, key.sign(t, fmt.Appendf(nil,
					`{"iss":"https://example.com","sub":"subject","aud":"client","exp":%d}`,
					time.Now().Add(time.Hour).Unix())))
			}

			requested := make(chan struct{})
			release := make(chan struct{})
			var requests atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				if n == 1 {
					// Pause until the test holds the cache's read lock.
					close(requested)
					select {
					case <-release:
					case <-ctx.Done():
						return
					}
					if failRefresh {
						http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
						return
					}
				}
				// Return only key 0 on the first request, then only key 1.
				i := min(int(n)-1, len(keys)-1)
				if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{
					Keys: []jose.JSONWebKey{keys[i].jwk()},
				}); err != nil {
					t.Errorf("serving keys: %v", err)
				}
			}))
			defer func() {
				cancel()
				s.Close()
			}()

			client := s.Client()
			client.Timeout = 10 * time.Second
			rks := NewRemoteKeySet(ClientContext(ctx, client), s.URL)
			verifier := NewVerifier("https://example.com", rks, &Config{
				ClientID:             "client",
				SupportedSigningAlgs: []string{ES256},
			})

			// The cache is empty, so the key 0 token starts the first request.
			verified := make(chan error, 1)
			go func() {
				_, err := verifier.Verify(ctx, tokens[0])
				verified <- err
			}()
			select {
			case <-requested:
			case <-ctx.Done():
				t.Fatal("timed out waiting for refresh request")
			}

			// Canceling one waiter must not cancel the shared refresh.
			canceled, cancelWaiter := context.WithCancel(ctx)
			cancelWaiter()
			if _, err := verifier.Verify(canceled, tokens[0]); err == nil || !strings.Contains(err.Error(), context.Canceled.Error()) {
				t.Fatalf("canceled waiter error = %v, want context.Canceled", err)
			}

			func() {
				// Finish the HTTP response while a read lock blocks the cache update.
				rks.mu.RLock()
				defer rks.mu.RUnlock()
				inflight := rks.inflight
				close(release)

				// Wait until the fetch reaches the cache update. A waiting writer
				// blocks new readers, so TryRLock fails while we hold our read lock.
				for rks.mu.TryRLock() {
					rks.mu.RUnlock()
					select {
					case <-ctx.Done():
						t.Fatal("timed out waiting for refresh publication")
					default:
						runtime.Gosched()
					}
				}
				// Callers must not be notified until the cache update can finish.
				select {
				case <-inflight.wait():
					t.Error("refresh completed before publishing cache and clearing inflight")
				default:
				}
			}()

			// With the lock released, the first caller gets success or a fetch error.
			select {
			case err := <-verified:
				if (err != nil) != failRefresh {
					t.Fatalf("refresh verification error = %v, failRefresh = %t", err, failRefresh)
				}
			case <-ctx.Done():
				t.Fatal("timed out waiting for refresh verification")
			}

			// Key 1 was not in the first response. Its token must trigger a second
			// request and succeed immediately, including after a failed first fetch.
			if _, err := verifier.Verify(ctx, tokens[1]); err != nil {
				t.Fatalf("verifying after rotation: %v", err)
			}
			// Key 1 is now cached. Verifying it again must keep the count at two.
			if _, err := verifier.Verify(ctx, tokens[1]); err != nil {
				t.Fatalf("verifying rotated key from cache: %v", err)
			}
			if got := requests.Load(); got != 2 {
				t.Fatalf("JWKS requests = %d, want 2", got)
			}

			// Key 0 is absent from both the cache and server now. Each verification
			// must fetch and fail, bringing the request count to four.
			for range 2 {
				if _, err := verifier.Verify(ctx, tokens[0]); err == nil {
					t.Fatal("verified a key absent from the refreshed JWKS")
				}
			}
			if got := requests.Load(); got != 4 {
				t.Fatalf("JWKS requests after unknown kid = %d, want 4", got)
			}
		})
	}
}

func TestUpdateKeysSendsCacheControlNoCache(t *testing.T) {
	ctx := t.Context()

	key := newRSAKey(t)
	var requestHeaders []http.Header

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestHeaders = append(requestHeaders, r.Header.Clone())
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{key.jwk()},
		}); err != nil {
			panic(err)
		}
	}))
	defer s.Close()

	rks := newRemoteKeySet(ctx, s.URL)

	payload := []byte("a secret")
	jws, err := jose.ParseSignedCompact(key.sign(t, payload), allAlgs)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rks.verify(ctx, jws); err != nil {
		t.Fatalf("failed to verify: %v", err)
	}

	if len(requestHeaders) == 0 {
		t.Fatal("expected at least one request to the JWKS endpoint")
	}
	for i, h := range requestHeaders {
		if got := h.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("request %d: expected Cache-Control: no-cache, got %q", i, got)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	ctx := b.Context()

	key := newRSAKey(b)

	now := time.Date(2022, 1, 29, 0, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	payload := fmt.Appendf(nil, `{
		"iss": "https://example.com",
		"sub": "test_user",
		"aud": "test_client_id",
		"exp": %d
	}`, exp.Unix())

	idToken := key.sign(b, payload)
	server := &keyServer{
		keys: jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{key.jwk()},
		},
	}
	s := httptest.NewServer(server)
	defer s.Close()

	rks := NewRemoteKeySet(ctx, s.URL)
	verifier := NewVerifier("https://example.com", rks, &Config{
		ClientID: "test_client_id",
		Now:      func() time.Time { return now },
	})

	// Trigger the remote key set to query the public keys and cache them.
	if _, err := verifier.Verify(ctx, idToken); err != nil {
		b.Fatalf("verifying id token: %v", err)
	}

	for b.Loop() {
		if _, err := verifier.Verify(ctx, idToken); err != nil {
			b.Fatalf("verifying id token: %v", err)
		}
	}
}

func TestJWKParseWithIgnoredKeys(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := jose.JSONWebKey{
		Key:       priv.Public(),
		Use:       "sig",
		Algorithm: string(jose.ES256),
		KeyID:     "key1",
	}
	pubRaw, err := json.Marshal(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	privKey := jose.JSONWebKey{
		Key:       priv,
		Use:       "sig",
		Algorithm: string(jose.ES256),
		KeyID:     "key1",
	}

	hf := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{
			"keys": [
				`+string(pubRaw)+`,
				{
					"alg": "ES256K",
					"kty": "EC",
					"x": "vsk5i5YJu8H_VPL7DWTgVGXBPrqgkyNmYvfgOrVut38",
					"y": "Mrg56tBhVeorHPXK1LbTX2jP7rEqOHIatM96HFzVMIU",
					"crv": "secp256k1",
					"kid": "oidc-es256k-1",
					"use": "sig"
				}
			]
		}`)
	}

	ks := NewRemoteKeySet(t.Context(), httptest.NewServer(http.HandlerFunc(hf)).URL)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: &privKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	got, err := ks.VerifySignature(t.Context(), serialized)
	if err != nil {
		t.Fatalf("failed to verify signature: %v", err)
	}
	if string(got) != "payload" {
		t.Errorf("expected payload %q got %q", "payload", string(got))
	}
}

func TestJWKParseWithUnsupportedKeys(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := jose.JSONWebKey{
		Key:       priv.Public(),
		Use:       "sig",
		Algorithm: string(jose.ES256),
		KeyID:     "key1",
	}
	pubRaw, err := json.Marshal(pubKey)
	if err != nil {
		t.Fatal(err)
	}
	privKey := jose.JSONWebKey{
		Key:       priv,
		Use:       "sig",
		Algorithm: string(jose.ES256),
		KeyID:     "key1",
	}

	hf := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{
			"keys": [
				`+string(pubRaw)+`,
				{
					"kty": "OKP",
					"crv": "Ed448",
					"kid": "oidc-ed448-1",
					"use": "sig",
					"x": "gH1eRK-6hW6ZoAy2k11U4L5uaIaMaZTMCf1cAbsxsYLvTqV2-TQG1PNyLOrhZkMyzUJulMc1wAfH"
				},
				{
					"kty": "OKP",
					"crv": "X448",
					"kid": "oidc-x448-1",
					"use": "enc",
					"x": "5Tegc13rI3bLqrCiUo-Cg1Ijjaj0l1aZrkVfUFbp-B5CGSj5z3wdAr3B0K7pPYDm9qbtjmMKOf0"
				}
			]
		}`)
	}

	ks := NewRemoteKeySet(t.Context(), httptest.NewServer(http.HandlerFunc(hf)).URL)

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: &privKey}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	serialized, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	got, err := ks.VerifySignature(t.Context(), serialized)
	if err != nil {
		t.Fatalf("failed to verify signature: %v", err)
	}
	if string(got) != "payload" {
		t.Errorf("expected payload %q got %q", "payload", string(got))
	}
}
