package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/tl"
)

func testGate(made *int) func() (*adnl.Gateway, error) {
	return func() (*adnl.Gateway, error) { *made++; return &adnl.Gateway{}, nil }
}

// bodyRLDP serves headers at once and bodies in two parts. Paths in slow never get their first
// part; paths in slow2 never get their second.
type bodyRLDP struct {
	fakeRLDP
	mx      sync.Mutex
	paths   map[string]string // request id -> path
	bad     func(path string, seqno int32) bool
	body    string
	etag    string
	headers atomic.Int32
}

func (f *bodyRLDP) DoQuery(ctx context.Context, _ uint64, q, result tl.Serializable) error {
	switch r := q.(type) {
	case Request:
		f.headers.Add(1)
		f.mx.Lock()
		if f.paths == nil {
			f.paths = map[string]string{}
		}
		f.paths[string(r.ID)] = r.URL
		f.mx.Unlock()
		*result.(*Response) = Response{Version: "HTTP/1.1", StatusCode: 200, Reason: "OK", Headers: []Header{{Name: "Etag", Value: f.etag}}}
		return nil
	case GetNextPayloadPart:
		f.mx.Lock()
		path := f.paths[string(r.ID)]
		f.mx.Unlock()
		if f.closed.Load() {
			return errors.New("closed")
		}
		if f.bad != nil && f.bad(path, r.Seqno) {
			<-ctx.Done()
			return ctx.Err()
		}
		half := len(f.body) / 2
		p := result.(*PayloadPart)
		if r.Seqno == 0 {
			*p = PayloadPart{Data: []byte(f.body[:half])}
		} else {
			*p = PayloadPart{Data: []byte(f.body[half:]), IsLast: true}
		}
		return nil
	}
	return errors.New("unexpected query")
}

// No other test reads a body, so the timings are set once and left.
var fastBodies sync.Once

type rotateRig struct {
	tr    *Transport
	mx    sync.Mutex
	made  []*bodyRLDP
	gens  []int
	setup func(n int, c *bodyRLDP)
}

func (r *rotateRig) clients() int { r.mx.Lock(); defer r.mx.Unlock(); return len(r.made) }

func newRotateRig(t *testing.T, setup func(n int, c *bodyRLDP)) *rotateRig {
	t.Helper()
	fastBodies.Do(func() {
		BodyPartTimeout, BodyStallAfter, retireQuiet, movePoll = 400*time.Millisecond, 40*time.Millisecond, 100*time.Millisecond, 5*time.Millisecond
	})
	r := &rotateRig{setup: setup}
	r.tr = newTestTransport(okResolver(t, time.Millisecond), &fakeDHT{addrs: []string{"1.2.3.4:1"}})
	r.tr.dialRLDP = func(key ed25519.PublicKey, addr, _ string) (RLDP, error) { // t.mx is held, as in connectRLDP
		c := &bodyRLDP{body: "hello world!", etag: "v1"}
		c.addr = addr
		r.mx.Lock()
		r.setup(len(r.made), c)
		r.made = append(r.made, c)
		gen := 0
		if h := r.tr.history[serverKey(key)]; h != nil {
			gen = h.generation
		}
		r.gens = append(r.gens, gen)
		r.mx.Unlock()
		return c, nil
	}
	t.Cleanup(r.tr.stop)
	return r
}

func (r *rotateRig) get(ctx context.Context, url string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Host = req.URL.Host
	resp, err := r.tr.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func (r *rotateRig) both(urls ...string) (out []string, errs []error) {
	out, errs = make([]string, len(urls)), make([]error, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func() { defer wg.Done(); out[i], errs[i] = r.get(context.Background(), u) }()
	}
	wg.Wait()
	return
}

func big(path string, _ int32) bool { return strings.HasPrefix(path, "/big") }

func TestTwoStalledBodiesReplaceTheConnectionAndArriveOverTheNewOne(t *testing.T) {
	r := newRotateRig(t, func(n int, c *bodyRLDP) {
		if n == 0 {
			c.bad = big
		}
	})
	out, errs := r.both("http://a.ton/big1", "http://b.ton/big2")
	for i := range out {
		if errs[i] != nil || out[i] != "hello world!" {
			t.Fatalf("%d: %q %v; both must be fetched again over the new connection", i, out[i], errs[i])
		}
	}
	if r.clients() != 2 || r.gens[1] != 1 {
		t.Fatalf("clients %d, generations %v; want one replacement under the next identity", r.clients(), r.gens)
	}
	if out, err := r.get(context.Background(), "http://a.ton/big3"); err != nil || out != "hello world!" || r.clients() != 2 {
		t.Fatalf("after the replacement: %q %v, clients %d", out, err, r.clients())
	}
	time.Sleep(300 * time.Millisecond)
	if !r.made[0].closed.Load() || r.made[1].closed.Load() {
		t.Fatal("the old connection must be closed once quiet, the new one kept")
	}
}

// weathersite.ton: one page that always stalls must not take its server's other sites with it.
func TestOneURLNeverReplacesTheConnection(t *testing.T) {
	r := newRotateRig(t, func(_ int, c *bodyRLDP) { c.bad = big })
	for i := 0; i < 2; i++ {
		_, errs := r.both("http://a.ton/big", "http://a.ton/big")
		if errs[0] == nil || errs[1] == nil {
			t.Fatal("a body that never comes must end as an error")
		}
	}
	if r.clients() != 1 {
		t.Fatalf("clients %d; one URL replaced the connection", r.clients())
	}
}

func TestATransferOnTheOldConnectionFinishes(t *testing.T) {
	release := make(chan struct{})
	r := newRotateRig(t, func(n int, c *bodyRLDP) {
		if n == 0 {
			c.bad = func(p string, seq int32) bool {
				if p == "/long" && seq == 1 {
					<-release // in flight while the connection is replaced
					return false
				}
				return big(p, seq)
			}
		}
	})
	done := make(chan error, 1)
	go func() {
		s, err := r.get(context.Background(), "http://c.ton/long")
		if err == nil && s != "hello world!" {
			err = errors.New(s)
		}
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	r.both("http://a.ton/big1", "http://b.ton/big2")
	if r.clients() != 2 {
		t.Fatal("not replaced")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the transfer in flight was cut by the replacement: %v", err)
	}
}

func TestReplacementsAreHeldToOnePerInterval(t *testing.T) {
	r := newRotateRig(t, func(_ int, c *bodyRLDP) { c.bad = big }) // every connection is bad
	for i := 0; i < 3; i++ {
		r.both("http://a.ton/big1", "http://b.ton/big2")
	}
	if r.clients() != 2 {
		t.Fatalf("clients %d; want 2 (one replacement)", r.clients())
	}
}

func TestAReaderWhoLeavesIsNotAStall(t *testing.T) {
	r := newRotateRig(t, func(_ int, c *bodyRLDP) { c.bad = big })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for _, u := range []string{"http://a.ton/big1", "http://b.ton/big2"} {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = r.get(ctx, u) }()
	}
	wg.Wait()
	time.Sleep(60 * time.Millisecond)
	r.tr.mx.RLock()
	defer r.tr.mx.RUnlock()
	if len(r.tr.history) != 0 {
		t.Fatal("a reader leaving replaced the connection")
	}
}

// Bytes already passed on cannot be taken back, and another version of the file must not be glued on.
func TestABodyIsNotMovedWhenItCannotBeTheSame(t *testing.T) {
	r := newRotateRig(t, func(n int, c *bodyRLDP) {
		if n == 0 {
			c.bad = func(p string, seq int32) bool { return big(p, seq) && (p != "/big1" || seq == 1) }
		} else {
			c.etag = "v2"
		}
	})
	out, errs := r.both("http://a.ton/big1", "http://b.ton/big2")
	if errs[0] == nil || out[0] != "hello " {
		t.Fatalf("a half-sent body: %q %v; want its first half and an error", out[0], errs[0])
	}
	if errs[1] == nil || out[1] != "" {
		t.Fatalf("a changed file: %q %v; want an error and no bytes", out[1], errs[1])
	}
}

func TestIdentitiesAreUsedInTurnAndBounded(t *testing.T) {
	tr := newTestTransport(okResolver(t, 0), &fakeDHT{})
	defer tr.stop()
	made := 0
	tr.newGate = testGate(&made)
	seen := map[any]bool{}
	for g := 0; g < 20; g++ {
		tr.history["k"] = &serverHistory{generation: g}
		seen[tr.gateForLocked("k")] = true
	}
	if made != spareGates-1 || len(seen) != spareGates {
		t.Fatalf("made %d, seen %d; want %d identities in all", made, len(seen), spareGates)
	}
}

func TestAnIdentityStillInUseIsNotUsedAgain(t *testing.T) {
	r := newRotateRig(t, func(int, *bodyRLDP) {})
	if _, err := r.get(context.Background(), "http://a.ton/"); err != nil {
		t.Fatal(err)
	}
	if err := r.tr.RotateServerOf("a.ton"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.get(context.Background(), "http://a.ton/"); err != nil {
		t.Fatal(err)
	}
	r.tr.mx.Lock()
	for _, h := range r.tr.history {
		if !h.open[0] {
			t.Error("the first identity's connection is still open and not marked so")
		}
		h.open[2] = true // as if it had not closed since the last time round
	}
	r.tr.mx.Unlock()
	if err := r.tr.RotateServerOf("a.ton"); err == nil {
		t.Fatal("replaced under an identity still in use")
	}
	time.Sleep(300 * time.Millisecond)
	r.tr.mx.Lock()
	defer r.tr.mx.Unlock()
	for _, h := range r.tr.history {
		if h.open[0] {
			t.Error("closed, but still marked open")
		}
	}
}

func TestAHeaderStallReconnectsUnderTheNextIdentity(t *testing.T) {
	r := newRotateRig(t, func(int, *bodyRLDP) {})
	act, err := r.tr.actorFor(context.Background(), "a.ton", nil)
	if err != nil {
		t.Fatal(err)
	}
	c := act.(*rldpInfo).ActiveClient
	r.tr.dropClient("a.ton", act.(*rldpInfo), c)
	r.tr.dropClient("a.ton", act.(*rldpInfo), c) // a second request on the same dead client
	if _, err := r.tr.actorFor(context.Background(), "a.ton", c); err != nil {
		t.Fatal(err)
	}
	if len(r.gens) != 2 || r.gens[1] != 1 {
		t.Fatalf("generations %v; want 0 then 1", r.gens)
	}
}

func TestServerKeyIsHex(t *testing.T) {
	if !bytes.Equal([]byte(serverKey([]byte{1, 255})), []byte("01ff")) {
		t.Fatal("serverKey must match serverFor's map key")
	}
}
