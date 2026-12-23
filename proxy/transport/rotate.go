package transport

// ton2web fork: replacing a connection whose bodies stall.
//
// Measured 2026-12-23. All sites on one server share one connection. Production's connection to a
// server with 46 listed sites had gone bad in a way the header timeout cannot see: headers and
// small files arrived in half a second, but of six files asked for at once two or three got no body
// and were cut after 15 s. A new process on the same host, same binary, same minutes, got 24 of 24
// where production got 14 of 24. Nothing ever replaced the bad connection: only a missing HEADER did.
//
// So: when two different URLs on one connection wait longer than BodyStallAfter for a body part
// within BodyStallWindow, the connection is retired. New requests get a new one, under another ADNL
// identity (a peer keeps state per identity, and we do not know which side's state is bad).
// Transfers still running on the old one keep it until they are done. One URL alone is never enough:
// weathersite.ton stalls on a healthy connection too, and it has 46 neighbours.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl"
)

var (
	BodyPartTimeout   = 15 * time.Second // as the library's default, now explicit
	BodyStallAfter    = 5 * time.Second
	BodyStallWindow   = time.Minute
	RotateEvery       = 2 * time.Minute // at most one replacement per server in this time
	retireQuiet       = 20 * time.Second
	retireMax         = 5 * time.Minute
	movePoll          = 100 * time.Millisecond
	errMoved          = errors.New("connection replaced while waiting for the body")
	errDifferentReply = errors.New("the repeated request got a different answer")
)

// The library cannot fully release an identity from the shared socket (each keeps a 1 MB queue), so
// there is a fixed number of them, made when first needed and used in turn. Not a small number: an
// identity used again seconds after its connection closed got no answer from the server for about
// 20 s (measured 2026-12-23). With RotateEvery, 16 come round after 32 minutes.
const spareGates = 16

// serverHistory outlives a server's clients: which identity its next connection uses.
type serverHistory struct {
	generation int
	rotatedAt  time.Time
	open       [spareGates]bool // identities whose retired connection is not closed yet
}

type bodyStall struct {
	url string
	at  time.Time
}

// SetGateFactory gives the transport a way to make further identities. Call before serving.
func (t *Transport) SetGateFactory(f func() (*adnl.Gateway, error)) { t.newGate = f }

// gateForLocked is the identity for the server's next connection. t.mx is held (serverFor).
func (t *Transport) gateForLocked(key string) *adnl.Gateway {
	h := t.history[key]
	if h == nil || h.generation%spareGates == 0 || t.newGate == nil {
		return t.gate
	}
	i := h.generation%spareGates - 1
	if t.spare[i] == nil {
		g, err := t.newGate()
		if err != nil {
			log.Warn().Err(err).Msg("no further adnl identity, using the first")
			return t.gate
		}
		t.spare[i] = g
	}
	return t.spare[i]
}

// noteBodyStall records that url waits for a body part, and retires the connection when a second
// URL does so too.
func (t *Transport) noteBodyStall(sc *serverClient, url string) {
	metrics.bodyStall.Add(1)
	now := time.Now()
	t.mx.Lock()
	if sc.retired.Load() || t.servers[sc.key] != sc {
		t.mx.Unlock()
		return
	}
	kept := sc.bodyStalls[:0]
	other := false
	for _, s := range sc.bodyStalls {
		if now.Sub(s.at) < BodyStallWindow && s.url != url {
			kept = append(kept, s)
			other = true
		}
	}
	sc.bodyStalls = append(kept, bodyStall{url, now})
	if len(sc.bodyStalls) > 16 {
		sc.bodyStalls = sc.bodyStalls[1:]
	}
	if !other {
		t.mx.Unlock()
		return
	}
	if h := t.history[sc.key]; h != nil && (now.Sub(h.rotatedAt) < RotateEvery || !h.nextFree()) {
		t.mx.Unlock()
		metrics.rotateHeld.Add(1)
		return
	}
	t.retireLocked(sc, now)
	t.mx.Unlock()
	t.afterRetire(sc)
}

// nextFree: a gateway holds one peer per server, so an identity whose old connection is still open
// must not be used for a new one (closing the old would close both).
func (h *serverHistory) nextFree() bool { return !h.open[(h.generation+1)%spareGates] }

// nextIdentityLocked moves a server whose headers stalled to its next identity (dropClient).
func (t *Transport) nextIdentityLocked(key string) {
	h := t.history[key]
	if h == nil {
		h = &serverHistory{}
		t.history[key] = h
	}
	if h.nextFree() {
		h.generation++
	}
}

func (t *Transport) retireLocked(sc *serverClient, now time.Time) {
	h := t.history[sc.key]
	if h == nil {
		h = &serverHistory{}
		t.history[sc.key] = h
	}
	sc.identity = h.generation % spareGates
	h.open[sc.identity] = true
	h.generation++
	h.rotatedAt = now
	sc.retired.Store(true)
	delete(t.servers, sc.key)
}

// afterRetire detaches the sites and closes the client once nothing arrives on it any more.
func (t *Transport) afterRetire(sc *serverClient) {
	metrics.rotated.Add(1)
	log.Warn().Str("server", sc.key).Msg("bodies stall: connection replaced")
	t.clearClient(sc.rl)
	atomic.StoreInt64(&sc.lastPartAt, time.Now().UnixNano())
	go func() {
		started := time.Now()
		for time.Since(started) < retireMax &&
			time.Since(time.Unix(0, atomic.LoadInt64(&sc.lastPartAt))) < retireQuiet {
			select {
			case <-t.globalCtx.Done():
				return
			case <-time.After(retireQuiet / 10):
			}
		}
		t.clearClient(sc.rl)
		sc.rl.Close()
		t.mx.Lock()
		t.history[sc.key].open[sc.identity] = false
		t.mx.Unlock()
	}()
}

// RotateServerOf replaces the connection a host uses now. For the trial build's debug endpoint.
func (t *Transport) RotateServerOf(host string) error {
	s := t.site(host)
	s.mx.Lock()
	act, _ := s.Actor.(*rldpInfo)
	s.mx.Unlock()
	if act == nil || act.server == nil {
		return fmt.Errorf("%s has no connection", host)
	}
	t.mx.Lock()
	if t.servers[act.server.key] != act.server {
		t.mx.Unlock()
		return fmt.Errorf("%s: already replaced", host)
	}
	if h := t.history[act.server.key]; h != nil && !h.nextFree() {
		t.mx.Unlock()
		return fmt.Errorf("%s: the next identity is still in use", host)
	}
	t.retireLocked(act.server, time.Now())
	t.mx.Unlock()
	t.afterRetire(act.server)
	return nil
}

// nextPart asks for one body part. A wait past BodyStallAfter is noted; if the connection is
// replaced meanwhile and movable is set, it returns errMoved at once.
func (t *Transport) nextPart(ctx context.Context, sc *serverClient, url string, qid []byte, seqno int32, movable bool) (*PayloadPart, error) {
	ctx, cancel := context.WithTimeout(ctx, BodyPartTimeout)
	defer cancel()
	type answer struct {
		part *PayloadPart
		err  error
	}
	ch := make(chan answer, 1)
	go func() {
		var part PayloadPart
		err := sc.rl.DoQuery(ctx, _RLDPMaxAnswerSize*1000, GetNextPayloadPart{
			ID:           qid,
			Seqno:        seqno,
			MaxChunkSize: _ChunkSize * 100,
		}, &part)
		ch <- answer{&part, err}
	}()

	late := time.NewTimer(BodyStallAfter)
	defer late.Stop()
	var poll <-chan time.Time
	for {
		select {
		case a := <-ch:
			if a.err != nil {
				return nil, a.err
			}
			atomic.StoreInt64(&sc.lastPartAt, time.Now().UnixNano())
			return a.part, nil
		case <-late.C:
			t.noteBodyStall(sc, url)
			if movable {
				tick := time.NewTicker(movePoll)
				defer tick.Stop()
				poll = tick.C
			}
		case <-poll:
			if sc.retired.Load() {
				return nil, errMoved
			}
		}
	}
}

// moveBody repeats a request, none of whose body has been passed on, over the new connection and
// copies the body into dr. The headers are already with the visitor, so the answer must match them.
func (t *Transport) moveBody(request *http.Request, host string, first *http.Response, dr *dataStreamer) error {
	actor, err := t.actorFor(request.Context(), host, nil)
	if err != nil {
		return err
	}
	act, ok := actor.(*rldpInfo)
	if !ok || act.server == nil {
		return errDifferentReply
	}
	resp, err := t.doRldpHttp(act.server, host, request, false)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	same := resp.StatusCode == first.StatusCode && resp.ContentLength == first.ContentLength
	for _, k := range []string{"Content-Encoding", "Content-Type", "Content-Range", "Etag", "Last-Modified"} {
		same = same && resp.Header.Get(k) == first.Header.Get(k)
	}
	if !same {
		return errDifferentReply
	}
	if _, err = io.Copy(dr, resp.Body); err != nil {
		return err
	}
	metrics.bodyMoved.Add(1)
	return nil
}

func serverKey(key []byte) string { return hex.EncodeToString(key) }
