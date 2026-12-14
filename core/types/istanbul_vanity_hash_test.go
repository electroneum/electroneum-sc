// Copyright 2026 The electroneum-sc Authors
// This file is part of the electroneum-sc library.
//
// The electroneum-sc library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The electroneum-sc library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the electroneum-sc library. If not, see <http://www.gnu.org/licenses/>.

package types

import (
	"math/big"
	"testing"

	"github.com/electroneum/electroneum-sc/common"
)

// Reported via Bugcrowd: FilteredHeader tried the legacy Istanbul decode first,
// and that decode starts 32 bytes into the extra-data, which for a QBFT header
// with a longer vanity is the proposer's own bytes. Shaped right, they make the
// legacy decode succeed for one particular committed-seal count, and the
// legacy filter then leaves the block hash depending on how many seals are
// attached. The seals sign QBFTHashWithRoundNumber, which doesn't change, so
// one quorum certified blocks with different hashes.

// legacyCraftedVanity returns a vanity, the length of extra's, that makes the
// legacy Istanbul decode of extra[32:] succeed when written into extra. It
// relies on lengths only, so the seals' contents don't matter, but the result
// only works for the number of committed seals extra has.
//
// Before the proposer seal the fake legacy extra is [[], Seal, CommittedSeal],
// where Seal swallows everything up to the real committed seals. After it,
// it's [[], "", [X, ProposerSeal]], where X swallows everything up to the real
// proposer seal.
func legacyCraftedVanity(t testing.TB, extra *QBFTExtra) []byte {
	t.Helper()
	enc := mustEncode(t, extra)
	if enc[0] != 0xf9 || (enc[3] != 0xb8 && enc[3] != 0xb9) {
		t.Fatalf("extra-data too short to craft: %x", enc[:4])
	}
	vanityStart := 3 + 1 + int(enc[3]-0xb7)
	n := len(enc)
	var fake []byte
	if len(extra.ProposerSeal) == 0 {
		m, s := n-35, n-len(mustEncode(t, extra.CommittedSeal))-39
		fake = []byte{0xf9, byte(m >> 8), byte(m), 0xc0, 0xb9, byte(s >> 8), byte(s)}
	} else {
		m, c, x := n-35, n-40, n-len(mustEncode(t, extra.ProposerSeal))-43
		if x < 256 {
			t.Fatalf("vanity too short to craft: swallowed string is %d bytes", x)
		}
		fake = []byte{0xf9, byte(m >> 8), byte(m), 0xc0, 0x80, 0xf9, byte(c >> 8), byte(c), 0xb9, byte(x >> 8), byte(x)}
	}
	at := IstanbulExtraVanity - vanityStart
	if at < 0 || at+len(fake) > len(extra.VanityData) {
		t.Fatalf("vanity of %d bytes too short to craft", len(extra.VanityData))
	}
	vanity := append([]byte{}, extra.VanityData...)
	copy(vanity[at:], fake)
	return vanity
}

func TestFilteredHeaderIgnoresCraftedVanity(t *testing.T) {
	vals := []common.Address{{0x01}, {0x02}, {0x03}, {0x04}}
	for _, tt := range []struct {
		name         string
		proposerSeal []byte
	}{
		{"pre-fork", nil},
		{"post-fork", seal(0x91)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			quorum := [][]byte{seal(0x01), seal(0x02), seal(0x03)}
			extra := &QBFTExtra{VanityData: make([]byte, 400), Validators: vals, CommittedSeal: quorum, ProposerSeal: tt.proposerSeal}
			extra.VanityData = legacyCraftedVanity(t, extra)

			header := func(seals [][]byte, round uint32) *Header {
				e := *extra
				e.CommittedSeal, e.Round = seals, round
				return &Header{
					ParentHash: common.Hash{1},
					Number:     big.NewInt(100),
					Difficulty: big.NewInt(1),
					GasLimit:   30_000_000,
					Time:       1234,
					MixDigest:  IstanbulDigest,
					Extra:      mustEncode(t, &e),
				}
			}
			atQuorum := header(quorum, 0)
			allSeals := header(append(quorum, seal(0x04)), 0)
			nextRound := header(quorum, 1)

			// Make sure the craft is live: the legacy decode accepts it and the
			// old legacy-first order hashed the two seal counts differently.
			if _, err := ExtractIstanbulExtra(atQuorum); err != nil {
				t.Fatalf("crafted extra-data doesn't decode as legacy Istanbul: %v", err)
			}
			if rlpHash(legacyFirstFilteredHeader(atQuorum)) == rlpHash(legacyFirstFilteredHeader(allSeals)) {
				t.Fatal("legacy-first order hashes both seal counts the same, the craft isn't exercising anything")
			}

			// Every variant must hash as QBFT: the seals and the round don't count.
			want := rlpHash(QBFTFilteredHeaderWithRound(atQuorum, 0))
			for name, h := range map[string]*Header{"quorum seals": atQuorum, "all seals": allSeals, "next round": nextRound} {
				if have := h.Hash(); have != want {
					t.Errorf("%s: hash %x, want %x", name, have, want)
				}
			}
		})
	}
}
