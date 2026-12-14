package backend

import (
	"bytes"
	"testing"
	"time"

	"github.com/electroneum/electroneum-sc/consensus/misc"
	"github.com/electroneum/electroneum-sc/core/types"
)

// A validator's miner extra-data is raw bytes, up to 32 through miner_setExtra
// and up to 65 through --miner.extradata. Whatever its length, the validator
// has to keep building blocks the rest of the chain accepts, with the first 32
// bytes as the vanity.
func TestMinerExtraBuildsValidBlocks(t *testing.T) {
	for _, n := range []int{0, 31, 32, 33, 65} {
		chain, engine := newBlockChain(1)
		parent := chain.Genesis()
		extra := bytes.Repeat([]byte{'x'}, n)

		header := makeHeader(parent, engine.config)
		header.Coinbase = engine.Address()
		header.Extra = append([]byte{}, extra...)
		if chain.Config().IsLondon(header.Number) {
			header.BaseFee = misc.CalcBaseFee(chain.Config(), parent.Header())
		}
		if err := engine.Prepare(chain, header); err != nil {
			engine.Stop()
			t.Fatalf("%d-byte extra: Prepare: %v", n, err)
		}
		state, err := chain.StateAt(parent.Root())
		if err != nil {
			t.Fatal(err)
		}
		block, err := engine.FinalizeAndAssemble(chain, header, state, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		resultCh := make(chan *types.Block, 1)
		go engine.Seal(chain, block, resultCh, make(chan struct{}))
		var sealed *types.Block
		select {
		case sealed = <-resultCh:
		case <-time.After(10 * time.Second):
			engine.Stop()
			t.Fatalf("%d-byte extra: block never sealed", n)
		}
		if _, err := chain.InsertChain(types.Blocks{sealed}); err != nil {
			engine.Stop()
			t.Fatalf("%d-byte extra: sealed block rejected: %v", n, err)
		}

		qbftExtra, err := types.ExtractQBFTExtra(chain.CurrentBlock().Header())
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, types.IstanbulExtraVanity)
		copy(want, extra)
		if !bytes.Equal(qbftExtra.VanityData, want) {
			t.Errorf("%d-byte extra: vanity %x, want %x", n, qbftExtra.VanityData, want)
		}
		engine.Stop()
	}
}
