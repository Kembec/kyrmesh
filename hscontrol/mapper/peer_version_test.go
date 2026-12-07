package mapper

import (
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

	b.peerVersionFor(id, 152)
	b.peerVersionFor(id, 152)

	if g, _ := b.guesses.Load(id); g != 152 {
		t.Fatalf("same guess twice: got %d, want 152", g)
	}

	b.peerVersionFor(id, 148)

	if g, _ := b.guesses.Load(id); g != mixedGuess {
		t.Fatalf("two viewers, two guesses: got %d, want mixed", g)
	}
}

// A peer whose version becomes known is described with it, and the guess made
// before is consumed by the connection, not left behind.
func TestPeerVersionForPrefersKnown(t *testing.T) {
	b := NewBatcher(time.Second, 1, nil)
	id := types.NodeID(5)

	if v := b.peerVersionFor(id, 152); v != 152 {
		t.Fatalf("unknown peer: got %d, want the viewer's 152", v)
	}

	b.versions.Store(id, 148)

	if v := b.peerVersionFor(id, 152); v != 148 {
		t.Fatalf("known peer: got %d, want its own 148", v)
	}

	if g, _ := b.guesses.Load(id); g != 152 {
		t.Fatalf("a known version must not change the earlier guess: got %d", g)
	}
}

// nodeAddedPending reports whether the node has a queued full-node refresh of origin.
func nodeAddedPending(nc *multiChannelNodeConn, origin types.NodeID) bool {
	nc.pendingMu.Lock()
	defer nc.pendingMu.Unlock()

	for _, c := range nc.pending {
		if c.Reason == "node added" && c.OriginNode == origin {
			return true
		}
	}

	return false
}

// After a server restart peers were described with a guess; the node's own
// version, when it connects, decides whether they are told again (KEM-805).
func TestAddNodeCorrectsGuessedVersion(t *testing.T) {
	cases := []struct {
		name      string
		guesses   []tailcfg.CapabilityVersion
		connectAs tailcfg.CapabilityVersion
		wantSent  bool
	}{
		{"guess_differs", []tailcfg.CapabilityVersion{152}, 148, true},
		{"guess_matches", []tailcfg.CapabilityVersion{148}, 148, false},
		{"mixed_guesses", []tailcfg.CapabilityVersion{152, 140}, 148, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, normalBufferSize)
			t.Cleanup(cleanup)

			b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)
			b.mapper.batcher = b
			b.Start()
			t.Cleanup(b.Close)

			a, peer := testData.Nodes[0].n.ID, testData.Nodes[1].n.ID

			peerConn := newMultiChannelNodeConn(peer, b.mapper)
			peerConn.addConnection(&connectionEntry{id: "peer", c: make(chan *tailcfg.MapResponse, normalBufferSize), version: 152})
			b.nodes.Store(peer, peerConn)

			for _, g := range tc.guesses {
				b.peerVersionFor(a, g)
			}

			ch := make(chan *tailcfg.MapResponse, normalBufferSize)
			require.NoError(t, b.AddNode(a, ch, tc.connectAs, nil))

			assert.Equal(t, tc.wantSent, nodeAddedPending(peerConn, a))
			assert.Equal(t, tc.connectAs, b.PeerVersion(a))

			resp, err := b.MapResponseFromChange(peer, change.FullUpdate())
			require.NoError(t, err)
			require.NotNil(t, resp)

			for _, p := range resp.Peers {
				if p.ID == a.NodeID() {
					assert.Equal(t, tc.connectAs, p.Cap, "peer must be described with its own version")
				}
			}
		})
	}
}

// When the newest session leaves, the older one is what the node runs: peers
// are told again, and the node's own map uses the same version.
func TestRemoveNewestSessionRefreshesPeers(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, normalBufferSize)
	t.Cleanup(cleanup)

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)
	b.mapper.batcher = b

	a, peer := testData.Nodes[0].n.ID, testData.Nodes[1].n.ID

	peerConn := newMultiChannelNodeConn(peer, b.mapper)
	b.nodes.Store(peer, peerConn)

	nc := newMultiChannelNodeConn(a, b.mapper)
	oldCh := make(chan *tailcfg.MapResponse, 1)
	newCh := make(chan *tailcfg.MapResponse, 1)
	nc.addConnection(&connectionEntry{id: "old", c: oldCh, version: 148})
	nc.addConnection(&connectionEntry{id: "new", c: newCh, version: 152})
	b.nodes.Store(a, nc)
	b.versions.Store(a, 152)

	assert.Equal(t, tailcfg.CapabilityVersion(152), nc.latestVersion())

	// send() drops a failed connection before RemoveNode runs: the version
	// that left must come from what was announced, not from the connections.
	require.True(t, nc.removeConnectionByChannel(newCh))
	assert.True(t, b.RemoveNode(a, newCh))
	assert.True(t, nodeAddedPending(peerConn, a), "peers hold 152, the node runs 148")
	assert.Equal(t, tailcfg.CapabilityVersion(148), b.PeerVersion(a))

	// An older session leaving while the newest stays changes nothing.
	peerConn.pendingMu.Lock()
	peerConn.pending = nil
	peerConn.pendingMu.Unlock()

	nc.addConnection(&connectionEntry{id: "newer", c: newCh, version: 160})
	b.versions.Store(a, 160)
	assert.True(t, b.RemoveNode(a, oldCh))
	assert.False(t, nodeAddedPending(peerConn, a))
}

// A failed initial map must not hide the version change: peers still hold the
// old one, so the reconnect with the new one has to refresh them.
func TestFailedInitialMapKeepsVersionChange(t *testing.T) {
	testData, cleanup := setupBatcherWithTestData(t, NewBatcherAndMapper, 1, 2, normalBufferSize)
	t.Cleanup(cleanup)

	b := NewBatcher(time.Hour, 1, testData.Batcher.mapper)
	b.mapper.batcher = b
	b.Start()
	t.Cleanup(b.Close)

	a, peer := testData.Nodes[0].n.ID, testData.Nodes[1].n.ID

	peerConn := newMultiChannelNodeConn(peer, b.mapper)
	b.nodes.Store(peer, peerConn)
	b.versions.Store(a, 152)

	// Nobody reads this channel: the initial map send times out.
	require.Error(t, b.AddNode(a, make(chan *tailcfg.MapResponse), 148, nil))

	stored, _ := b.versions.Load(a)
	require.Equal(t, tailcfg.CapabilityVersion(152), stored, "a failed attempt must not store its version")
	require.False(t, nodeAddedPending(peerConn, a))

	require.NoError(t, b.AddNode(a, make(chan *tailcfg.MapResponse, normalBufferSize), 148, nil))
	assert.True(t, nodeAddedPending(peerConn, a), "peers hold 152, the node now runs 148")
}
