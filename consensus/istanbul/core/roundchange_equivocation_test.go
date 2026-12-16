package core

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"sync"
	"testing"

	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/common/prque"
	"github.com/electroneum/electroneum-sc/consensus/istanbul"
	qbfttypes "github.com/electroneum/electroneum-sc/consensus/istanbul/types"
	"github.com/electroneum/electroneum-sc/consensus/istanbul/validator"
	"github.com/electroneum/electroneum-sc/core/types"
	"github.com/electroneum/electroneum-sc/crypto"
	"github.com/electroneum/electroneum-sc/log"
	"github.com/electroneum/electroneum-sc/rlp"
	"github.com/electroneum/electroneum-sc/trie"
)

// A validator's ROUND-CHANGE used to be replaced by whatever it sent next for
// the same round, while the prepared block taken from the first one stayed. A
// validator holding PREPAREs for a block nobody else had prepared could send a
// ROUND-CHANGE carrying them, then one saying nothing was prepared. The proposer
// kept the block but had no ROUND-CHANGE left in its set to justify re-proposing
// it, so it proposed nothing. Done every round, that stalls the chain. A second
// ROUND-CHANGE that changes what a validator says it prepared is now dropped.

// signingBackend signs with a real key and keeps everything it broadcasts.
type signingBackend struct {
	viewBindingBackend
	key  *ecdsa.PrivateKey
	sent map[uint64][][]byte
}

func (b *signingBackend) Sign(data []byte) ([]byte, error) {
	return crypto.Sign(crypto.Keccak256(data), b.key)
}

func (b *signingBackend) Broadcast(_ istanbul.ValidatorSet, code uint64, payload []byte) error {
	b.sent[code] = append(b.sent[code], payload)
	return nil
}

// newSigningCore returns self's core in round 1 of sequence 1, round 0 having
// failed.
func newSigningCore(valSet istanbul.ValidatorSet, self common.Address, key *ecdsa.PrivateKey) (*core, *signingBackend) {
	valSet = valSet.Copy()
	valSet.CalcProposer(common.Address{}, 1)
	backend := &signingBackend{key: key, sent: make(map[uint64][][]byte)}
	backend.addr = self
	view := &istanbul.View{Sequence: big.NewInt(1), Round: big.NewInt(1)}
	c := &core{
		address:     self,
		state:       StateAcceptRequest,
		logger:      log.New(),
		cleanLogger: log.New(),
		backend:     backend,
		valSet:      valSet,
		validateFn: func(data []byte, sig []byte) (common.Address, error) {
			return istanbul.CheckValidatorSignature(valSet, data, sig)
		},
		backlogs:          make(map[common.Address]*prque.Prque),
		backlogsBytes:     make(map[common.Address]int),
		backlogsMu:        new(sync.Mutex),
		currentMutex:      new(sync.Mutex),
		current:           newRoundState(view, valSet, nil, nil, nil, nil, func(common.Hash) bool { return false }),
		roundChangeSet:    newRoundChangeSet(valSet),
		pendingRequests:   prque.New(nil),
		pendingRequestsMu: new(sync.Mutex),
	}
	c.roundChangeSet.NewRound(big.NewInt(1))
	return c, backend
}

// wireBlock is a block for sequence 1 that survives being sent in a
// ROUND-CHANGE: it has a QBFT extra to hash and a body matching its header.
func wireBlock(t *testing.T, coinbase common.Address, time uint64) *types.Block {
	t.Helper()
	header := makeProposalBlock(t, 1).Header()
	header.Coinbase = coinbase
	header.Time = time
	return types.NewBlock(header, nil, nil, nil, trie.NewStackTrie(nil))
}

// The reported attack, end to end with real signatures. Round 0's proposer
// gathered a quorum of PREPAREs for its block that no one else holds. In round
// 1 it sends a ROUND-CHANGE with them, then one saying it prepared nothing.
// The second one has to be dropped, the round 1 proposer has to propose once
// the others' ROUND-CHANGEs make a quorum, and another validator has to accept
// that proposal. The opposite order has to work too.
func TestHandleEncodedMsg_ConflictingRoundChangeDoesNotStopProposal(t *testing.T) {
	for _, n := range []int{4, 9} {
		for _, preparedFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d validators, prepared first %v", n, preparedFirst), func(t *testing.T) {
				keys := make(map[common.Address]*ecdsa.PrivateKey, n)
				addrs := make([]common.Address, 0, n)
				for i := 0; i < n; i++ {
					key, err := crypto.GenerateKey()
					if err != nil {
						t.Fatal(err)
					}
					addr := crypto.PubkeyToAddress(key.PublicKey)
					keys[addr] = key
					addrs = append(addrs, addr)
				}
				policy := istanbul.NewRoundRobinProposerPolicy()
				policy.Use(istanbul.ValidatorSortByByte())
				valSet := validator.NewSet(addrs, policy)
				// Round robin from an empty last proposer: validator 0 had
				// round 0 and is the attacker, validator 1 has round 1.
				vals := valSet.List()
				attacker, proposer, other := vals[0].Address(), vals[1].Address(), vals[2].Address()

				c, backend := newSigningCore(valSet, proposer, keys[proposer])
				if !c.isProposer() {
					t.Fatal("test setup: not the round 1 proposer")
				}
				quorum := c.QuorumSize()
				own := wireBlock(t, proposer, 2)
				c.current.pendingRequest = &Request{Proposal: own}

				prepared := wireBlock(t, attacker, 1)
				var prepares []*qbfttypes.Prepare
				for _, v := range vals[:quorum] {
					p := qbfttypes.NewPrepare(big.NewInt(1), big.NewInt(0), prepared.Hash())
					signQBFTMessage(t, p, keys[v.Address()])
					prepares = append(prepares, p)
				}
				roundChange := func(src common.Address, withBlock bool) []byte {
					rc := qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(1), nil, nil, false)
					if withBlock {
						rc = qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(1), big.NewInt(0), prepared, false)
						rc.Justification = prepares
					}
					signQBFTMessage(t, rc, keys[src])
					data, err := rlp.EncodeToBytes(rc)
					if err != nil {
						t.Fatal(err)
					}
					return data
				}

				if err := c.handleEncodedMsg(qbfttypes.RoundChangeCode, roundChange(attacker, preparedFirst)); err != nil {
					t.Fatalf("attacker's first ROUND-CHANGE: %v", err)
				}
				if err := c.handleEncodedMsg(qbfttypes.RoundChangeCode, roundChange(attacker, !preparedFirst)); !errors.Is(err, errConflictingRoundChange) {
					t.Errorf("attacker's second ROUND-CHANGE: have %v, want %v", err, errConflictingRoundChange)
				}
				// Everyone else has nothing prepared, and the quorum completes.
				for _, v := range vals[1:quorum] {
					if err := c.handleEncodedMsg(qbfttypes.RoundChangeCode, roundChange(v.Address(), false)); err != nil {
						t.Fatalf("ROUND-CHANGE from %x: %v", v.Address(), err)
					}
				}

				sent := backend.sent[qbfttypes.PreprepareCode]
				if len(sent) != 1 {
					t.Fatalf("proposer sent %d PRE-PREPAREs at the ROUND-CHANGE quorum, want 1", len(sent))
				}
				m, err := qbfttypes.Decode(qbfttypes.PreprepareCode, sent[0])
				if err != nil {
					t.Fatal(err)
				}
				want := own.Hash()
				if preparedFirst {
					want = prepared.Hash()
				}
				if got := m.(*qbfttypes.Preprepare).Proposal.Hash(); got != want {
					t.Fatalf("proposed %x, want %x", got, want)
				}

				// Another validator takes the proposal and votes for it.
				v, vBackend := newSigningCore(valSet, other, keys[other])
				if err := v.handleEncodedMsg(qbfttypes.PreprepareCode, sent[0]); err != nil {
					t.Fatalf("validator rejected the proposal: %v", err)
				}
				if v.state != StatePreprepared || len(vBackend.sent[qbfttypes.PrepareCode]) != 1 {
					t.Fatalf("validator didn't vote for the proposal: state %v, %d PREPAREs", v.state, len(vBackend.sent[qbfttypes.PrepareCode]))
				}
			})
		}
	}
}

// roundChangeTo builds a ROUND-CHANGE for round 2 of sequence 1. A nil block
// means nothing was prepared.
func roundChangeTo(src common.Address, block *types.Block, preparedRound int64, bad bool, prepares []*qbfttypes.Prepare) *qbfttypes.RoundChange {
	rc := qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(2), nil, nil, false)
	if block != nil {
		rc = qbfttypes.NewRoundChange(big.NewInt(1), big.NewInt(2), big.NewInt(preparedRound), block, bad)
		rc.Justification = prepares
	}
	rc.SetSource(src)
	rc.SetSignature([]byte{0x01})
	return rc
}

// Only a change in what was prepared is refused. A validator's ROUND-CHANGE
// can reach us more than once, and the PREPAREs and block riding along aren't
// signed, so a relayed copy can arrive without them ahead of the real one.
// That one still has to count, so a repeat of the same claim replaces what's
// stored the way it always did.
func TestHandleRoundChange_OnlyAChangedClaimIsRefused(t *testing.T) {
	block := makeProposalBlock(t, 1)
	header := block.Header()
	header.Time = 7
	another := types.NewBlockWithHeader(header)

	c0 := newRoundChangeTestCore(4, 1, 2)
	var addrs []common.Address
	for _, v := range c0.valSet.List() {
		addrs = append(addrs, v.Address())
	}
	quorum := c0.QuorumSize()
	prepares := makeAttackPrepares(addrs, quorum, 1, 0, block.Hash())
	src := addrs[3]

	nothing := roundChangeTo(src, nil, 0, false, nil)
	full := roundChangeTo(src, block, 0, false, prepares)
	bare := roundChangeTo(src, block, 0, false, nil)
	flagged := roundChangeTo(src, block, 0, true, prepares)
	laterRound := roundChangeTo(src, block, 1, false, makeAttackPrepares(addrs, quorum, 1, 1, block.Hash()))
	otherBlock := roundChangeTo(src, another, 0, false, makeAttackPrepares(addrs, quorum, 1, 0, another.Hash()))

	for name, tc := range map[string]struct {
		first, second *qbfttypes.RoundChange
		refused       bool
		stored        *types.Block // prepared block we should end up holding
	}{
		"exact repeat":                    {first: full, second: full, stored: block},
		"PREPAREs only on the second":     {first: bare, second: full, stored: block},
		"PREPAREs only on the first":      {first: full, second: bare, stored: block},
		"bad-proposal flag on the second": {first: full, second: flagged, stored: block},
		"prepared, then nothing":          {first: full, second: nothing, refused: true, stored: block},
		"nothing, then prepared":          {first: nothing, second: full, refused: true},
		"another prepared round":          {first: full, second: laterRound, refused: true, stored: block},
		"another block":                   {first: full, second: otherBlock, refused: true, stored: block},
	} {
		t.Run(name, func(t *testing.T) {
			c := newRoundChangeTestCore(4, 1, 2)
			c.valSet, c.roundChangeSet = c0.valSet, newRoundChangeSet(c0.valSet)
			c.roundChangeSet.NewRound(big.NewInt(2))
			c.backend = &sealCheckBackend{verifySeals: func(istanbul.Proposal) error { return nil }}

			if err := c.handleRoundChange(tc.first); err != nil {
				t.Fatalf("first: %v", err)
			}
			err := c.handleRoundChange(tc.second)
			if tc.refused != errors.Is(err, errConflictingRoundChange) || (!tc.refused && err != nil) {
				t.Fatalf("second: have %v, refused %v", err, tc.refused)
			}
			if n := c.roundChangeSet.getRCMessagesForGivenRound(big.NewInt(2)); n != 1 {
				t.Fatalf("%d messages stored for one validator", n)
			}
			want := tc.second
			if tc.refused {
				want = tc.first
			}
			if got := c.roundChangeSet.roundChanges[2].Get(src); got != want {
				t.Errorf("stored %v, want %v", got, want)
			}
			_, got := c.highestPrepared(big.NewInt(2))
			if (got == nil) != (tc.stored == nil) || (got != nil && got.Hash() != tc.stored.Hash()) {
				t.Errorf("prepared block held: %v, want %v", got, tc.stored)
			}
			assertPreparedBlockBacked(t, c, 2)
		})
	}
}

// assertPreparedBlockBacked checks the prepared block held for round has a
// ROUND-CHANGE in the set claiming it, so the proposer can justify it.
func assertPreparedBlockBacked(t *testing.T, c *core, round uint64) {
	t.Helper()
	preparedRound, block := c.highestPrepared(new(big.Int).SetUint64(round))
	if block == nil {
		return
	}
	for _, m := range c.roundChangeSet.roundChanges[round].Values() {
		rc := m.(*qbfttypes.RoundChange)
		if rc.PreparedRound != nil && rc.PreparedRound.Cmp(preparedRound) == 0 && rc.PreparedDigest == block.Hash() {
			return
		}
	}
	t.Fatalf("holding prepared block %x from round %v, but no ROUND-CHANGE in the set claims it", block.Hash(), preparedRound)
}

// Whatever validators send, in whatever order, the prepared block held for a
// round has to stay backed by the set, and once everyone's ROUND-CHANGE is in
// it has to justify a re-proposal.
func TestHandleRoundChange_PreparedBlockStaysBacked(t *testing.T) {
	block := makeProposalBlock(t, 1)
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 2000; trial++ {
		c := newRoundChangeTestCore(4, 1, 2)
		c.backend = &sealCheckBackend{verifySeals: func(istanbul.Proposal) error { return nil }}
		var addrs []common.Address
		for _, v := range c.valSet.List() {
			addrs = append(addrs, v.Address())
		}
		quorum := c.QuorumSize()
		prepares := makeAttackPrepares(addrs, quorum, 1, 0, block.Hash())
		kinds := []func(common.Address) *qbfttypes.RoundChange{
			func(src common.Address) *qbfttypes.RoundChange { return roundChangeTo(src, nil, 0, false, nil) },
			func(src common.Address) *qbfttypes.RoundChange { return roundChangeTo(src, block, 0, false, prepares) },
			func(src common.Address) *qbfttypes.RoundChange { return roundChangeTo(src, block, 0, false, nil) },
			func(src common.Address) *qbfttypes.RoundChange { return roundChangeTo(src, block, 0, true, prepares) },
		}
		for step := 0; step < 12; step++ {
			rc := kinds[rng.Intn(len(kinds))](addrs[rng.Intn(len(addrs))])
			if err := c.handleRoundChange(rc); err != nil && !errors.Is(err, errConflictingRoundChange) {
				t.Fatalf("trial %d step %d: %v", trial, step, err)
			}
			assertPreparedBlockBacked(t, c, 2)
		}
		if c.roundChangeSet.getRCMessagesForGivenRound(big.NewInt(2)) < len(addrs) {
			continue
		}
		_, held := c.highestPrepared(big.NewInt(2))
		if held == nil {
			continue
		}
		var payloads []*qbfttypes.SignedRoundChangePayload
		for _, m := range c.roundChangeSet.roundChanges[2].Values() {
			payloads = append(payloads, &m.(*qbfttypes.RoundChange).SignedRoundChangePayload)
		}
		if err := isJustified(big.NewInt(1), big.NewInt(2), held, payloads, c.roundChangeSet.prepareMessages[2], quorum, c.valSet); err != nil {
			t.Fatalf("trial %d: prepared block held with every ROUND-CHANGE in doesn't justify: %v", trial, err)
		}
	}
}
