package qbftengine

import (
	"bytes"
	"crypto/ecdsa"
	"math/big"
	"testing"

	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/consensus/istanbul"
	istanbulcommon "github.com/electroneum/electroneum-sc/consensus/istanbul/common"
	"github.com/electroneum/electroneum-sc/consensus/istanbul/validator"
	"github.com/electroneum/electroneum-sc/consensus/misc"
	"github.com/electroneum/electroneum-sc/core/types"
	"github.com/electroneum/electroneum-sc/crypto"
	"github.com/electroneum/electroneum-sc/params"
	"github.com/electroneum/electroneum-sc/rlp"
)

// Reported via Bugcrowd: a proposer could write a vanity longer than 32 bytes
// and shape it so Header.Hash read the extra-data as legacy Istanbul, which
// left the block hash depending on how many committed seals were attached. The
// seals don't cover that, so the quorum that commits a block at 2F+1 seals
// also certified a copy with all N seals and a different hash.

// writeVanity replaces the vanity as is, for building headers Prepare wouldn't.
func writeVanity(vanity []byte) ApplyQBFTExtra {
	return func(qbftExtra *types.QBFTExtra) error {
		qbftExtra.VanityData = vanity
		return nil
	}
}

// legacyCraftedVanity is the same helper as in core/types: a vanity that makes
// the legacy Istanbul decode of extra[32:] succeed for the number of committed
// seals extra has. It relies on lengths only.
func legacyCraftedVanity(t testing.TB, extra *types.QBFTExtra) []byte {
	t.Helper()
	enc, err := rlp.EncodeToBytes(extra)
	if err != nil {
		t.Fatal(err)
	}
	encLen := func(v interface{}) int {
		b, err := rlp.EncodeToBytes(v)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	if enc[0] != 0xf9 || (enc[3] != 0xb8 && enc[3] != 0xb9) {
		t.Fatalf("extra-data too short to craft: %x", enc[:4])
	}
	vanityStart := 3 + 1 + int(enc[3]-0xb7)
	n := len(enc)
	var fake []byte
	if len(extra.ProposerSeal) == 0 {
		m, s := n-35, n-encLen(extra.CommittedSeal)-39
		fake = []byte{0xf9, byte(m >> 8), byte(m), 0xc0, 0xb9, byte(s >> 8), byte(s)}
	} else {
		m, c, x := n-35, n-40, n-encLen(extra.ProposerSeal)-43
		fake = []byte{0xf9, byte(m >> 8), byte(m), 0xc0, 0x80, 0xf9, byte(c >> 8), byte(c), 0xb9, byte(x >> 8), byte(x)}
	}
	at := types.IstanbulExtraVanity - vanityStart
	vanity := append([]byte{}, extra.VanityData...)
	copy(vanity[at:], fake)
	return vanity
}

// newValidators returns n fresh keys and their addresses, sorted the way
// Prepare writes them.
func newValidators(t *testing.T, n int) ([]*ecdsa.PrivateKey, []common.Address) {
	byAddr := make(map[common.Address]*ecdsa.PrivateKey)
	addrs := make([]common.Address, n)
	for i := range addrs {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = crypto.PubkeyToAddress(k.PublicKey)
		byAddr[addrs[i]] = k
	}
	sorted := validator.SortedAddresses(validator.NewSet(addrs, istanbul.NewProposerPolicy(istanbul.RoundRobin)).List())
	keys := make([]*ecdsa.PrivateKey, n)
	for i, a := range sorted {
		keys[i] = byAddr[a]
	}
	return keys, sorted
}

func vanityTestParent(t *testing.T, addrs []common.Address) *types.Header {
	parent := &types.Header{
		Number:     big.NewInt(0),
		MixDigest:  types.IstanbulDigest,
		Difficulty: istanbulcommon.DefaultDifficulty,
		Coinbase:   addrs[0],
		UncleHash:  types.EmptyUncleHash,
		Time:       1,
		GasLimit:   30_000_000,
		BaseFee:    big.NewInt(params.InitialBaseFee),
	}
	if err := ApplyHeaderQBFTExtra(parent, WriteValidators(addrs)); err != nil {
		t.Fatal(err)
	}
	return parent
}

func vanityTestChild(parent *types.Header, coinbase common.Address) *types.Header {
	return &types.Header{
		Number:     big.NewInt(1),
		ParentHash: parent.Hash(),
		MixDigest:  types.IstanbulDigest,
		Difficulty: istanbulcommon.DefaultDifficulty,
		Coinbase:   coinbase,
		UncleHash:  types.EmptyUncleHash,
		Time:       2,
		GasLimit:   30_000_000,
		BaseFee:    misc.CalcBaseFee(preForkConfig(), parent),
	}
}

// signCommittedSeals signs hdr's round-0 commit payload with every key.
func signCommittedSeals(t *testing.T, hdr *types.Header, keys []*ecdsa.PrivateKey) [][]byte {
	payload := PrepareCommittedSeal(hdr, 0)
	seals := make([][]byte, len(keys))
	for i, k := range keys {
		sig, err := crypto.Sign(payload, k)
		if err != nil {
			t.Fatal(err)
		}
		seals[i] = sig
	}
	return seals
}

// sealedCopies builds a block 1 header over parent with the given vanity,
// optionally crafted, and returns two copies carrying the same committed seals:
// one with a quorum of them and one with all of them. Post-fork the header also
// carries a proposer seal from keys[0].
func sealedCopies(t *testing.T, parent *types.Header, keys []*ecdsa.PrivateKey, addrs []common.Address, vanity []byte, craft, postFork bool) (atQuorum, allSeals *types.Header) {
	quorum := 2*len(keys)/3 + 1

	// Lay the header out with placeholder seals of the real sizes, so the
	// vanity can be crafted for a quorum's worth of them, then sign.
	hdr := vanityTestChild(parent, addrs[0])
	placeholders := make([][]byte, quorum)
	for i := range placeholders {
		placeholders[i] = make([]byte, types.IstanbulExtraSeal)
	}
	applies := []ApplyQBFTExtra{WriteValidators(addrs), writeVanity(vanity), writeCommittedSeals(placeholders)}
	if postFork {
		applies = append(applies, writeProposerSeal(make([]byte, types.IstanbulExtraSeal)))
	}
	if err := ApplyHeaderQBFTExtra(hdr, applies...); err != nil {
		t.Fatal(err)
	}
	if craft {
		extra, err := types.ExtractQBFTExtra(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if err := ApplyHeaderQBFTExtra(hdr, writeVanity(legacyCraftedVanity(t, extra))); err != nil {
			t.Fatal(err)
		}
	}
	if postFork {
		ps, err := crypto.Sign(crypto.Keccak256(sigHash(hdr).Bytes()), keys[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := ApplyHeaderQBFTExtra(hdr, writeProposerSeal(ps)); err != nil {
			t.Fatal(err)
		}
	}
	seals := signCommittedSeals(t, hdr, keys)

	atQuorum, allSeals = types.CopyHeader(hdr), types.CopyHeader(hdr)
	if err := ApplyHeaderQBFTExtra(atQuorum, writeCommittedSeals(seals[:quorum])); err != nil {
		t.Fatal(err)
	}
	if err := ApplyHeaderQBFTExtra(allSeals, writeCommittedSeals(seals)); err != nil {
		t.Fatal(err)
	}
	return atQuorum, allSeals
}

// The reported attack with real validator keys, before and after FutureFork:
// one set of committed seals, valid on a copy with 2F+1 of them and on a copy
// with all N. Those copies must now hash the same, and neither may pass header
// verification, while the same block with a 32-byte vanity still does.
func TestCraftedVanityRejected(t *testing.T) {
	for _, postFork := range []bool{false, true} {
		name := "pre-fork"
		if postFork {
			name = "post-fork"
		}
		t.Run(name, func(t *testing.T) {
			keys, addrs := newValidators(t, 4)
			valSet := validator.NewSet(addrs, istanbul.NewProposerPolicy(istanbul.RoundRobin))
			engine := NewEngine(&istanbul.Config{}, addrs[0], nil)

			cfg := preForkConfig()
			if postFork {
				cfg = futureForkConfig()
			}
			chain := newForkAwareChain(cfg)
			parent := vanityTestParent(t, addrs)
			chain.addHeader(parent)
			parents := []*types.Header{parent}

			// Control: the honest layout verifies either way.
			honestQuorum, honestAll := sealedCopies(t, parent, keys, addrs, make([]byte, types.IstanbulExtraVanity), false, postFork)
			for name, h := range map[string]*types.Header{"quorum seals": honestQuorum, "all seals": honestAll} {
				if err := engine.VerifyHeader(chain, h, parents, valSet); err != nil {
					t.Fatalf("honest header with %s rejected: %v", name, err)
				}
			}
			if honestQuorum.Hash() != honestAll.Hash() {
				t.Fatal("honest header hash depends on the seal count")
			}

			atQuorum, allSeals := sealedCopies(t, parent, keys, addrs, make([]byte, 400), true, postFork)

			// The craft is live and both copies carry valid signatures.
			if _, err := types.ExtractIstanbulExtra(atQuorum); err != nil {
				t.Fatalf("crafted extra-data doesn't decode as legacy Istanbul: %v", err)
			}
			for name, h := range map[string]*types.Header{"quorum seals": atQuorum, "all seals": allSeals} {
				if err := engine.verifyCommittedSeals(nil, h, parents, valSet); err != nil {
					t.Fatalf("%s: committed seals invalid: %v", name, err)
				}
				if postFork {
					if author, err := engine.Author(h); err != nil || author != addrs[0] {
						t.Fatalf("%s: proposer seal recovers %x (%v), want %x", name, author, err, addrs[0])
					}
				}
			}

			if atQuorum.Hash() != allSeals.Hash() {
				t.Errorf("hash depends on the seal count: %x at quorum, %x with all seals", atQuorum.Hash(), allSeals.Hash())
			}
			for name, h := range map[string]*types.Header{"quorum seals": atQuorum, "all seals": allSeals} {
				if err := engine.VerifyHeader(chain, h, parents, valSet); err != istanbulcommon.ErrInvalidVanityLength {
					t.Errorf("%s: VerifyHeader = %v, want %v", name, err, istanbulcommon.ErrInvalidVanityLength)
				}
			}
		})
	}
}

// Only a 32-byte vanity is accepted, whatever's in it.
func TestVerifyHeaderVanityLength(t *testing.T) {
	keys, addrs := newValidators(t, 4)
	valSet := validator.NewSet(addrs, istanbul.NewProposerPolicy(istanbul.RoundRobin))
	engine := NewEngine(&istanbul.Config{}, addrs[0], nil)
	parent := vanityTestParent(t, addrs)

	for _, n := range []int{0, 1, 31, 32, 33, 64, 400} {
		hdr := vanityTestChild(parent, addrs[0])
		if err := ApplyHeaderQBFTExtra(hdr, WriteValidators(addrs), writeVanity(bytes.Repeat([]byte{0xf9}, n))); err != nil {
			t.Fatal(err)
		}
		if err := ApplyHeaderQBFTExtra(hdr, writeCommittedSeals(signCommittedSeals(t, hdr, keys[:3]))); err != nil {
			t.Fatal(err)
		}
		err := engine.VerifyHeader(nil, hdr, []*types.Header{parent}, valSet)
		if n == types.IstanbulExtraVanity && err != nil {
			t.Errorf("%d-byte vanity rejected: %v", n, err)
		}
		if n != types.IstanbulExtraVanity && err != istanbulcommon.ErrInvalidVanityLength {
			t.Errorf("%d-byte vanity: VerifyHeader = %v, want %v", n, err, istanbulcommon.ErrInvalidVanityLength)
		}
	}
}

// Prepare takes the miner's extra-data as raw vanity, whatever it holds, cut or
// padded to the 32 bytes verifyHeader accepts. It must never fail over it: a
// node whose Prepare fails builds no blocks. Up to 31 bytes it must build
// exactly the extra-data it always has.
func TestPrepareVanityLength(t *testing.T) {
	_, addrs := newValidators(t, 4)
	valSet := validator.NewSet(addrs, istanbul.NewProposerPolicy(istanbul.RoundRobin))
	sorted := validator.SortedAddresses(valSet.List())
	engine := NewEngine(&istanbul.Config{}, addrs[0], nil)
	chain := newForkAwareChain(preForkConfig())
	parent := vanityTestParent(t, addrs)
	chain.addHeader(parent)

	text := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = 'a' + byte(i%26)
		}
		return b
	}
	encode := func(v interface{}) []byte {
		b, err := rlp.EncodeToBytes(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tt := range []struct {
		name  string
		extra []byte
	}{
		{"empty", nil},
		{"short", []byte("etn-sc")},
		{"31 bytes", text(31)},
		{"32 bytes, the most miner_setExtra allows", text(32)},
		{"33 bytes", text(33)},
		{"65 bytes, the most --miner.extradata allows", text(65)},
		{"default with a long Go version", encode([]interface{}{uint(0x060000), "geth", "go1.24.12 X:nocoverageredesign", "linux"})},
		{"already QBFT-encoded", encode(&types.QBFTExtra{VanityData: text(40)})},
	} {
		hdr := vanityTestChild(parent, addrs[0])
		hdr.Extra = append([]byte{}, tt.extra...)
		if err := engine.Prepare(chain, hdr, valSet); err != nil {
			t.Errorf("%s: Prepare: %v", tt.name, err)
			continue
		}
		extra, err := types.ExtractQBFTExtra(hdr)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		want := make([]byte, types.IstanbulExtraVanity)
		copy(want, tt.extra)
		if !bytes.Equal(extra.VanityData, want) {
			t.Errorf("%s: vanity %x, want %x", tt.name, extra.VanityData, want)
		}
		if len(tt.extra) < types.IstanbulExtraVanity {
			unchanged := encode(&types.QBFTExtra{VanityData: want, Validators: sorted, CommittedSeal: [][]byte{}})
			if !bytes.Equal(hdr.Extra, unchanged) {
				t.Errorf("%s: extra-data changed:\nhave %x\nwant %x", tt.name, hdr.Extra, unchanged)
			}
		}
	}
}
