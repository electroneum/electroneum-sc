package backend

import (
	"testing"

	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/core/types"
)

// TestPrepareKeepsLastValidator checks the miner never writes a vote that
// would remove the only validator: with N=1 that vote passes on its own and
// leaves an empty set that can't seal or verify another block.
func TestPrepareKeepsLastValidator(t *testing.T) {
	chain, engine := newBlockChain(1)
	defer engine.Stop()

	self := engine.Address()
	engine.candidatesLock.Lock()
	engine.candidates[self] = false
	engine.candidatesLock.Unlock()

	block := makeBlock(chain, engine, chain.Genesis())

	candidate, _, err := engine.EngineForBlockNumber(block.Number()).ReadVote(block.Header())
	if err != nil {
		t.Fatalf("read vote: %v", err)
	}
	if candidate != (common.Address{}) {
		t.Fatalf("vote to remove the last validator was written: candidate=%s", candidate.Hex())
	}

	if _, err := chain.InsertChain(types.Blocks{block}); err != nil {
		t.Fatalf("insert block 1: %v", err)
	}
	snap, err := engine.snapshot(chain, block.NumberU64(), block.Hash(), nil)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if snap.ValSet.Size() != 1 {
		t.Fatalf("validator set size = %d, want 1", snap.ValSet.Size())
	}

	// The chain keeps going.
	next := makeBlock(chain, engine, block)
	if _, err := chain.InsertChain(types.Blocks{next}); err != nil {
		t.Fatalf("insert block 2: %v", err)
	}
}

// TestPrepareStillRemovesWithTwoValidators makes sure the guard only applies
// to the last validator: with two, a removal vote is still written.
func TestPrepareStillRemovesWithTwoValidators(t *testing.T) {
	chain, engine := newBlockChain(2)
	defer engine.Stop()

	snap, err := engine.snapshot(chain, 0, chain.Genesis().Hash(), nil)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var other common.Address
	for _, v := range snap.ValSet.List() {
		if v.Address() != engine.Address() {
			other = v.Address()
		}
	}

	engine.candidatesLock.Lock()
	engine.candidates[other] = false
	engine.candidatesLock.Unlock()

	block := makeBlockWithoutSeal(chain, engine, chain.Genesis(), true)
	candidate, authorize, err := engine.EngineForBlockNumber(block.Number()).ReadVote(block.Header())
	if err != nil {
		t.Fatalf("read vote: %v", err)
	}
	if candidate != other || authorize {
		t.Fatalf("vote = (%s, %v), want (%s, false)", candidate.Hex(), authorize, other.Hex())
	}
}
