package backend

import (
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/consensus"
	istanbulcommon "github.com/electroneum/electroneum-sc/consensus/istanbul/common"
	"github.com/electroneum/electroneum-sc/core/types"
	"github.com/electroneum/electroneum-sc/eth/fetcher"
	"github.com/electroneum/electroneum-sc/trie"
)

// junkFutureBlock is what any peer can send: a child of parent dated ahead
// of our clock, with nothing a validator signed and junk extra-data.
func junkFutureBlock(parent *types.Block, ahead time.Duration) *types.Block {
	header := &types.Header{
		ParentHash: parent.Hash(),
		Number:     new(big.Int).Add(parent.Number(), common.Big1),
		GasLimit:   parent.GasLimit(),
		Time:       uint64(time.Now().Add(ahead).Unix()),
		Difficulty: istanbulcommon.DefaultDifficulty,
		Extra:      make([]byte, types.IstanbulExtraVanity),
	}
	txs := types.Transactions{types.NewTx(&types.LegacyTx{V: big.NewInt(27), R: common.Big1, S: common.Big1})}
	return types.NewBlock(header, txs, nil, nil, trie.NewStackTrie(nil))
}

// A header dated ahead of the clock used to be reported as a future block
// before anything else about it was checked. The fetcher takes that as "fine,
// just early" and imports the block, which recovers every sender and keeps it
// to retry, so any peer could get unsealed junk that far. Only a header that
// passes everything else may be a future block.
func TestVerifyHeader_FutureJunkIsNotFutureBlock(t *testing.T) {
	chain, engine := newBlockChain(1)
	defer engine.Stop()

	junk := junkFutureBlock(chain.Genesis(), 20*time.Second)
	if err := engine.VerifyHeader(chain, junk.Header(), false); err != istanbulcommon.ErrInvalidExtraDataFormat {
		t.Fatalf("junk future header: have %v, want %v", err, istanbulcommon.ErrInvalidExtraDataFormat)
	}

	// Well formed but unsealed: fails on its seals, not as a future block.
	header := makeBlockWithoutSeal(chain, engine, chain.Genesis(), true).Header()
	header.Time = uint64(time.Now().Add(20 * time.Second).Unix())
	if err := engine.VerifyHeader(chain, header, false); err != istanbulcommon.ErrEmptyCommittedSeals {
		t.Fatalf("unsealed future header: have %v, want %v", err, istanbulcommon.ErrEmptyCommittedSeals)
	}

	// Sealed by the validators, it's a future block like before.
	sealed := commitWithProposerSeal(t, engine, types.NewBlockWithHeader(header))
	if err := engine.VerifyHeader(chain, sealed.Header(), false); err != consensus.ErrFutureBlock {
		t.Fatalf("sealed future header: have %v, want %v", err, consensus.ErrFutureBlock)
	}
	// And in a batch, the way InsertChain checks it.
	abort, results := engine.VerifyHeaders(chain, []*types.Header{sealed.Header()}, nil)
	defer close(abort)
	if err := <-results; err != consensus.ErrFutureBlock {
		t.Fatalf("sealed future header in a batch: have %v, want %v", err, consensus.ErrFutureBlock)
	}
}

// A proposal has no committed seals yet. An early one must still be put off
// until its time rather than rejected, and a broken early one rejected rather
// than put off.
func TestVerify_FutureProposalStillWaits(t *testing.T) {
	chain, engine := newBlockChain(1)
	defer engine.Stop()

	header := makeBlockWithoutSeal(chain, engine, chain.Genesis(), true).Header()
	header.Time = uint64(time.Now().Add(20 * time.Second).Unix())
	proposal := types.NewBlockWithHeader(header)

	duration, err := engine.Verify(proposal)
	if err != consensus.ErrFutureBlock {
		t.Fatalf("early proposal: have %v, want %v", err, consensus.ErrFutureBlock)
	}
	if duration <= 10*time.Second || duration > 20*time.Second {
		t.Fatalf("early proposal: wait %v, want about 20s", duration)
	}

	header = types.CopyHeader(header)
	header.MixDigest = common.Hash{0x01}
	if _, err := engine.Verify(types.NewBlockWithHeader(header)); err != istanbulcommon.ErrInvalidMixDigest {
		t.Fatalf("broken early proposal: have %v, want %v", err, istanbulcommon.ErrInvalidMixDigest)
	}

	// Not early, not sealed: verified in full, as before.
	if _, err := engine.Verify(makeBlockWithoutSeal(chain, engine, chain.Genesis(), true)); err != nil {
		t.Fatalf("proposal on time: %v", err)
	}
}

// The reported path end to end: junk future blocks given to the block
// fetcher. They must not reach import, and the peer that sent them is dropped.
func TestFetcher_DropsFutureJunk(t *testing.T) {
	chain, engine := newBlockChain(1)
	defer engine.Stop()

	inserted := make(chan types.Blocks, 1)
	dropped := make(chan string, 1)
	f := fetcher.NewBlockFetcher(false, nil, chain.GetBlockByHash,
		func(h *types.Header) error { return engine.VerifyHeader(chain, h, true) },
		func(*types.Block, bool) {},
		func() uint64 { return chain.CurrentBlock().NumberU64() },
		nil,
		func(blocks types.Blocks) (int, error) {
			inserted <- blocks
			return chain.InsertChain(blocks)
		},
		func(id string) { dropped <- id })
	f.Start()
	defer f.Stop()

	if err := f.Enqueue("attacker", junkFutureBlock(chain.Genesis(), 20*time.Second)); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-dropped:
		if id != "attacker" {
			t.Fatalf("dropped %q, want attacker", id)
		}
	case blocks := <-inserted:
		t.Fatalf("junk future block %x reached import", blocks[0].Hash())
	case <-time.After(5 * time.Second):
		t.Fatal("junk future block was neither imported nor dropped")
	}
	select {
	case <-inserted:
		t.Fatal("junk future block reached import")
	case <-time.After(100 * time.Millisecond):
	}

	// A sealed future block from the validators still goes to import, and is
	// kept for later rather than refused.
	header := makeBlockWithoutSeal(chain, engine, chain.Genesis(), true).Header()
	header.Time = uint64(time.Now().Add(20 * time.Second).Unix())
	sealed := commitWithProposerSeal(t, engine, types.NewBlockWithHeader(header))
	if _, err := chain.InsertChain(types.Blocks{sealed}); err != nil && !errors.Is(err, consensus.ErrFutureBlock) {
		t.Fatalf("sealed future block refused: %v", err)
	}
	if chain.GetBlockByHash(sealed.Hash()) != nil {
		t.Fatal("future block imported before its time")
	}
}
