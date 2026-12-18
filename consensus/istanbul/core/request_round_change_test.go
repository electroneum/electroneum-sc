package core

import (
	"math/big"
	"sync"
	"testing"

	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/consensus/istanbul"
	qbfttypes "github.com/electroneum/electroneum-sc/consensus/istanbul/types"
	"github.com/electroneum/electroneum-sc/core/types"
)

// newRequestTestProposer sets up a core that's the proposer for the given
// round of sequence 1, waiting in StateAcceptRequest. It returns the validator
// addresses with ours first.
func newRequestTestProposer(t *testing.T, round int64) (*core, *sealCheckBackend, []common.Address) {
	t.Helper()
	c := newRoundChangeTestCore(4, 1, round)
	backend := &sealCheckBackend{verifySeals: func(istanbul.Proposal) error { return nil }}
	c.backend = backend
	c.address = c.valSet.GetProposer().Address()
	backend.addr = c.address
	c.currentMutex = new(sync.Mutex)
	c.state = StateAcceptRequest

	addrs := []common.Address{c.address}
	for _, v := range c.valSet.List() {
		if v.Address() != c.address {
			addrs = append(addrs, v.Address())
		}
	}
	return c, backend, addrs
}

// ownBlock is a block for the given height that the miner might hand us. The
// tag keeps blocks for the same height apart.
func ownBlock(t *testing.T, number int64, tag uint64) *types.Block {
	t.Helper()
	header := makeProposalBlock(t, number).Header()
	header.Time = tag
	return types.NewBlockWithHeader(header)
}

// roundOneChanges builds a quorum of ROUND-CHANGEs for round 1 of sequence 1.
// With prepared set, each says that block was prepared in round 0 and carries
// the PREPAREs to back it.
func roundOneChanges(c *core, addrs []common.Address, prepared *types.Block) []*qbfttypes.RoundChange {
	var prepares []*qbfttypes.Prepare
	if prepared != nil {
		prepares = makeAttackPrepares(addrs, c.QuorumSize(), 1, 0, prepared.Hash())
	}
	rcs := make([]*qbfttypes.RoundChange, 0, c.QuorumSize())
	for _, src := range addrs[:c.QuorumSize()] {
		var rc *qbfttypes.RoundChange
		if prepared != nil {
			rc = qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(1), big.NewInt(0), prepared, false)
			rc.Justification = prepares
		} else {
			rc = qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(1), nil, nil, false)
		}
		rc.SetSource(src)
		rc.SetSignature([]byte{0x01})
		rcs = append(rcs, rc)
	}
	return rcs
}

// checkJustifiedProposal fails unless exactly one PRE-PREPARE went out, for
// round 1, proposing want, carrying the quorum of round-1 ROUND-CHANGEs and,
// when re-proposing a prepared block, the PREPAREs for it.
//
// isJustified itself already ran before the PRE-PREPARE was sent. It can't be
// rerun on the decoded copy here: senders aren't encoded, the receiver gets
// them from the signatures, and these are fake.
func checkJustifiedProposal(t *testing.T, c *core, backend *sealCheckBackend, want common.Hash, reproposal bool) {
	t.Helper()
	if len(backend.preprepares) != 1 {
		t.Fatalf("sent %d PRE-PREPAREs, want 1", len(backend.preprepares))
	}
	p := backend.preprepares[0]
	if p.Round.Cmp(big.NewInt(1)) != 0 {
		t.Fatalf("PRE-PREPARE for round %v, want 1", p.Round)
	}
	if got := p.Proposal.Hash(); got != want {
		t.Fatalf("proposed %x, want %x", got, want)
	}
	if n := len(p.JustificationRoundChanges); n < c.QuorumSize() {
		t.Fatalf("PRE-PREPARE carries %d ROUND-CHANGEs, want at least %d", n, c.QuorumSize())
	}
	for _, rc := range p.JustificationRoundChanges {
		if rc.Sequence.Cmp(big.NewInt(1)) != 0 || rc.Round.Cmp(big.NewInt(1)) != 0 {
			t.Fatalf("ROUND-CHANGE justification for %v/%v, want 1/1", rc.Sequence, rc.Round)
		}
	}
	if !reproposal {
		return
	}
	if n := len(p.JustificationPrepares); n < c.QuorumSize() {
		t.Fatalf("re-proposal carries %d PREPAREs, want at least %d", n, c.QuorumSize())
	}
	for _, prepare := range p.JustificationPrepares {
		if prepare.Digest != want {
			t.Fatalf("PREPARE justification for %x, want %x", prepare.Digest, want)
		}
	}
}

// The miner hands the round-1 proposer a block before the ROUND-CHANGE quorum
// is in. That used to go straight out as a PRE-PREPARE with no justification,
// which everyone rejects, and it marked the round as proposed so the real
// proposal never went out when the quorum arrived.
func TestHandleRequest_LaterRoundWaitsForRoundChangeQuorum(t *testing.T) {
	for name, withPrepared := range map[string]bool{
		"nothing prepared":          false,
		"block prepared in round 0": true,
	} {
		t.Run(name, func(t *testing.T) {
			c, backend, addrs := newRequestTestProposer(t, 1)
			own := ownBlock(t, 1, 1)
			var prepared *types.Block
			want := own.Hash()
			if withPrepared {
				prepared = ownBlock(t, 1, 2)
				want = prepared.Hash()
			}

			if err := c.handleRequest(&Request{Proposal: own}); err != nil {
				t.Fatalf("handleRequest: %v", err)
			}
			if len(backend.preprepares) != 0 {
				t.Fatalf("proposed before the ROUND-CHANGE quorum was in (%d PRE-PREPAREs)", len(backend.preprepares))
			}
			if c.current.preprepareSent.Sign() != 0 {
				t.Fatalf("round marked as proposed: preprepareSent = %v", c.current.preprepareSent)
			}

			for _, rc := range roundOneChanges(c, addrs, prepared) {
				if err := c.handleRoundChange(rc); err != nil {
					t.Fatalf("handleRoundChange: %v", err)
				}
			}
			checkJustifiedProposal(t, c, backend, want, withPrepared)

			// Another block from the miner doesn't get a second proposal out.
			if err := c.handleRequest(&Request{Proposal: ownBlock(t, 1, 3)}); err != nil {
				t.Fatalf("handleRequest: %v", err)
			}
			checkJustifiedProposal(t, c, backend, want, withPrepared)
		})
	}
}

// The ROUND-CHANGE quorum is in before the miner has given us anything, and
// there's no prepared block to fall back on, so there's nothing to propose
// yet. When the block turns up it has to go out with the justification.
func TestHandleRequest_ProposesWhenRoundChangeQuorumCameFirst(t *testing.T) {
	c, backend, addrs := newRequestTestProposer(t, 1)

	rcs := roundOneChanges(c, addrs, nil)
	for i, rc := range rcs {
		err := c.handleRoundChange(rc)
		if last := i == len(rcs)-1; !last && err != nil {
			t.Fatalf("handleRoundChange: %v", err)
		}
	}
	if len(backend.preprepares) != 0 {
		t.Fatalf("proposed with nothing to propose (%d PRE-PREPAREs)", len(backend.preprepares))
	}

	own := ownBlock(t, 1, 1)
	if err := c.handleRequest(&Request{Proposal: own}); err != nil {
		t.Fatalf("handleRequest: %v", err)
	}
	checkJustifiedProposal(t, c, backend, own.Hash(), false)
}

// With a block prepared in an earlier round, the quorum gets it re-proposed
// straight away. A fresh block from the miner afterwards neither replaces it
// nor gets a second PRE-PREPARE out.
func TestHandleRequest_KeepsPreparedBlockAfterRoundChangeQuorum(t *testing.T) {
	c, backend, addrs := newRequestTestProposer(t, 1)
	prepared := ownBlock(t, 1, 2)

	for _, rc := range roundOneChanges(c, addrs, prepared) {
		if err := c.handleRoundChange(rc); err != nil {
			t.Fatalf("handleRoundChange: %v", err)
		}
	}
	checkJustifiedProposal(t, c, backend, prepared.Hash(), true)

	if err := c.handleRequest(&Request{Proposal: ownBlock(t, 1, 1)}); err != nil {
		t.Fatalf("handleRequest: %v", err)
	}
	checkJustifiedProposal(t, c, backend, prepared.Hash(), true)
}

// Round 0 needs no justification, so the block goes out as soon as it's in.
func TestHandleRequest_FirstRoundProposesImmediately(t *testing.T) {
	c, backend, _ := newRequestTestProposer(t, 0)
	own := ownBlock(t, 1, 1)

	if err := c.handleRequest(&Request{Proposal: own}); err != nil {
		t.Fatalf("handleRequest: %v", err)
	}
	if len(backend.preprepares) != 1 {
		t.Fatalf("sent %d PRE-PREPAREs, want 1", len(backend.preprepares))
	}
	p := backend.preprepares[0]
	if p.Round.Sign() != 0 || p.Proposal.Hash() != own.Hash() {
		t.Fatalf("proposed %x in round %v, want %x in round 0", p.Proposal.Hash(), p.Round, own.Hash())
	}
}

// sendPreprepareMsg refuses a PRE-PREPARE after the first round that doesn't
// carry a quorum of ROUND-CHANGEs, and leaves the round free for the real one.
func TestSendPreprepareMsg_RefusesLaterRoundWithoutJustification(t *testing.T) {
	for name, count := range map[string]int{
		"no ROUND-CHANGEs":    -1,
		"empty ROUND-CHANGEs": 0,
		"short of a quorum":   2,
	} {
		t.Run(name, func(t *testing.T) {
			c, backend, addrs := newRequestTestProposer(t, 1)
			var rcs *qbftMsgSet
			if count >= 0 {
				rcs = newQBFTMsgSet(c.valSet)
				for _, rc := range roundOneChanges(c, addrs, nil)[:count] {
					rcs.Add(rc)
				}
			}
			c.sendPreprepareMsg(&Request{Proposal: ownBlock(t, 1, 1), RCMessages: rcs})
			if len(backend.preprepares) != 0 {
				t.Fatalf("sent %d PRE-PREPAREs, want none", len(backend.preprepares))
			}
			if c.current.preprepareSent.Sign() != 0 {
				t.Fatalf("round marked as proposed: preprepareSent = %v", c.current.preprepareSent)
			}
		})
	}
}
