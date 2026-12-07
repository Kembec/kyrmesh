package mapper

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
)

// A peer is described with its own capability version (KEM-805): the newest
// live connection wins, and between connections the last one announced.
func TestPeerVersionNewestThenRemembered(t *testing.T) {
	b := NewBatcher(time.Second, 1, nil)
	id := types.NodeID(5)

	if v := b.PeerVersion(id); v != 0 {
		t.Fatalf("unknown peer: got %d, want 0", v)
	}

	nc := newMultiChannelNodeConn(id, nil)
	oldCh := make(chan *tailcfg.MapResponse, 1)
	newCh := make(chan *tailcfg.MapResponse, 1)

	nc.addConnection(&connectionEntry{id: "old", c: oldCh, version: 148})
	nc.addConnection(&connectionEntry{id: "new", c: newCh, version: 152})
	b.nodes.Store(id, nc)
	b.versions.Store(id, 152)

	if v := b.PeerVersion(id); v != 152 {
		t.Fatalf("two sessions after an upgrade: got %d, want the newest 152", v)
	}

	nc.removeConnectionByChannel(oldCh)
	nc.removeConnectionByChannel(newCh)

	if v := b.PeerVersion(id); v != 152 {
		t.Fatalf("between connections: got %d, want the remembered 152", v)
	}
}

// A guess is remembered per peer; viewers of different versions make it mixed,
// so the peer's real version, whatever it is, triggers the correction.
func TestNoteGuessMarksMixed(t *testing.T) {
	b := NewBatcher(time.Second, 1, nil)
	id := types.NodeID(5)

	b.noteGuess(id, 152)
	b.noteGuess(id, 152)

	if g, _ := b.guesses.Load(id); g != 152 {
		t.Fatalf("same guess twice: got %d, want 152", g)
	}

	b.noteGuess(id, 148)

	if g, _ := b.guesses.Load(id); g != mixedGuess {
		t.Fatalf("two viewers, two guesses: got %d, want mixed", g)
	}
}
