// Copyright 2017 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package core

import (
	"time"

	"github.com/electroneum/electroneum-sc/common/hexutil"
	"github.com/electroneum/electroneum-sc/consensus"
	qbfttypes "github.com/electroneum/electroneum-sc/consensus/istanbul/types"
	"github.com/electroneum/electroneum-sc/core/types"
	"github.com/electroneum/electroneum-sc/rlp"
)

// sendPreprepareMsg is called either
// - when we are proposer after calling `miner.Seal(...)`
// - roundChange happens and we are the proposer

// It
// - creates and sign PRE-PREPARE message with block proposed on `miner.Seal()`
// - extends PRE-PREPARE message with ROUND-CHANGE and PREPARE justification
// - broadcast PRE-PREPARE message to other validators
func (c *core) sendPreprepareMsg(request *Request) {
	// c.current and c.valSet (checked in IsProposer()) is updated asynchronously in startNewRound(),
	// need to prevent race condition with mutex
	c.currentMutex.Lock()
	defer c.currentMutex.Unlock()
	logger := c.currentLogger(true, nil)

	// If I'm the proposer and I have the same sequence with the proposal
	if c.current.Sequence().Cmp(request.Proposal.Number()) == 0 && c.isProposer() {
		curView := c.currentView()

		// After the first round a PRE-PREPARE is only accepted with the
		// quorum of ROUND-CHANGEs for its round attached, so one without them
		// is rejected by everyone. Sending it anyway would also mark the round
		// as proposed, and the real one would never go out.
		if curView.Round.Sign() > 0 && (request.RCMessages == nil || request.RCMessages.Size() < c.QuorumSize()) {
			logger.Warn("[Consensus]: Not proposing without ROUND-CHANGE justification", "round", curView.Round)
			return
		}

		// Creates PRE-PREPARE message
		preprepare := qbfttypes.NewPreprepare(curView.Sequence, curView.Round, request.Proposal)
		preprepare.SetSource(c.Address())

		c.logger.Info("[Consensus]: Proposing new block", "sequence", curView.Sequence.Uint64())

		// Sign payload
		encodedPayload, err := preprepare.EncodePayloadForSigning()
		if err != nil {
			withMsg(logger, preprepare).Error("IBFT: failed to encode payload of PRE-PREPARE message", "err", err)
			return
		}
		signature, err := c.backend.Sign(encodedPayload)
		if err != nil {
			withMsg(logger, preprepare).Error("IBFT: failed to sign PRE-PREPARE message", "err", err)
			return
		}
		preprepare.SetSignature(signature)

		// Extend PRE-PREPARE message with ROUND-CHANGE justification
		if request.RCMessages != nil {
			preprepare.JustificationRoundChanges = make([]*qbfttypes.SignedRoundChangePayload, 0)
			for _, m := range request.RCMessages.Values() {
				preprepare.JustificationRoundChanges = append(preprepare.JustificationRoundChanges, &m.(*qbfttypes.RoundChange).SignedRoundChangePayload)
				withMsg(logger, preprepare).Trace("IBFT: add ROUND-CHANGE justification", "rc", m.(*qbfttypes.RoundChange).SignedRoundChangePayload)
			}
			withMsg(logger, preprepare).Trace("IBFT: extended PRE-PREPARE message with ROUND-CHANGE justifications", "justifications", preprepare.JustificationRoundChanges)
		}

		// Extend PRE-PREPARE message with PREPARE justification
		if request.PrepareMessages != nil {
			preprepare.JustificationPrepares = request.PrepareMessages
			withMsg(logger, preprepare).Trace("IBFT: extended PRE-PREPARE message with PREPARE justification", "justification", preprepare.JustificationPrepares)
		}

		// RLP-encode message
		payload, err := rlp.EncodeToBytes(&preprepare)
		if err != nil {
			withMsg(logger, preprepare).Error("IBFT: failed to encode PRE-PREPARE message", "err", err)
			return
		}

		logger = withMsg(logger, preprepare).New("block.number", preprepare.Proposal.Number().Uint64(), "block.hash", preprepare.Proposal.Hash().String())

		logger.Trace("IBFT: broadcast PRE-PREPARE message", "payload", hexutil.Encode(payload))

		// Broadcast RLP-encoded message
		if err = c.backend.Broadcast(c.valSet, preprepare.Code(), payload); err != nil {
			logger.Error("IBFT: failed to broadcast PRE-PREPARE message", "err", err)
			return
		}

		// Set the preprepareSent to the current round
		c.current.preprepareSent = curView.Round
	}
}

// isReproposal reports whether a PRE-PREPARE puts up a block that was already
// prepared: a round after the first, with PREPAREs that are all for this block.
// isJustified still has to check those PREPAREs are a real quorum.
func isReproposal(preprepare *qbfttypes.Preprepare) bool {
	if preprepare.Round.Sign() == 0 || len(preprepare.JustificationPrepares) == 0 {
		return false
	}
	digest := preprepare.Proposal.Hash()
	for _, p := range preprepare.JustificationPrepares {
		if p == nil || p.Digest != digest {
			return false
		}
	}
	return true
}

// handlePreprepareMsg is called when receiving a PRE-PREPARE message from the proposer

// It
// - validates PRE-PREPARE message was created by the right proposer node
// - validates PRE-PREPARE message justification
// - validates PRE-PREPARE message block proposal
func (c *core) handlePreprepareMsg(preprepare *qbfttypes.Preprepare) error {
	logger := c.currentLogger(true, preprepare)

	logger = logger.New("proposal.number", preprepare.Proposal.Number().Uint64(), "proposal.hash", preprepare.Proposal.Hash().String())

	c.logger.Trace("IBFT: handle PRE-PREPARE message")

	// Validates PRE-PREPARE message comes from current proposer
	if !c.valSet.IsProposer(preprepare.Source()) {
		logger.Warn("[Consensus]: Ignore PRE-PREPARE message from non proposer", "proposer", c.valSet.GetProposer().Address())
		return errNotFromProposer
	}

	// The block has to be the one for this sequence. Verify only checks a block
	// against its own parent, so without this the proposer could have us vote
	// for a second block at a height that's already final. That block imports
	// at the same total difficulty as the real one and can replace it. An older
	// height can't be re-proposed either, so getting one prepared locks every
	// validator on it until they restart.
	if preprepare.Proposal.Number().Cmp(preprepare.Sequence) != 0 {
		logger.Warn("[Consensus]: PRE-PREPARE proposal is not for this sequence", "sequence", preprepare.Sequence)
		return errInvalidProposalNumber
	}

	// Validates that the block's coinbase matches the authenticated PRE-PREPARE source.
	// This prevents a malicious proposer from setting header.Coinbase to another validator's
	// address and forging validator votes under that identity.
	//
	// The only legitimate case where Coinbase differs from Source is a round-change
	// re-proposal of a previously prepared block (round > 0 with PREPARE justifications).
	// The PREPARE quorum's signatures bind the block hash — which includes Coinbase —
	// so it cannot be forged. isJustified() below cryptographically validates these.
	//
	// In all other cases the proposer created the block and Coinbase must match Source.
	// We require both round > 0 AND PREPAREs present to take the relaxed path, because
	// justifications are not covered by the PRE-PREPARE signature and isJustified() is
	// only called at round > 0. Without both conditions an attacker could stuff fake
	// PREPAREs into a round-0 message to bypass the strict check.
	//
	// The PREPAREs also have to be for this block. Once a quorum of ROUND-CHANGEs
	// says the prepared block is bad, isJustified lets the proposer put up a new
	// block on the PREPAREs for the bad one. Nobody prepared that new block, so
	// it's the proposer's own and gets the strict check like any other.
	if block, ok := preprepare.Proposal.(*types.Block); ok {
		if isReproposal(preprepare) {
			if _, v := c.valSet.GetByAddress(block.Header().Coinbase); v == nil {
				logger.Warn("[Consensus]: Block coinbase is not a known validator",
					"coinbase", block.Header().Coinbase)
				return errInvalidBlockCoinbase
			}
		} else {
			if block.Header().Coinbase != preprepare.Source() {
				logger.Warn("[Consensus]: Block coinbase does not match PRE-PREPARE source",
					"coinbase", block.Header().Coinbase, "source", preprepare.Source())
				return errInvalidBlockCoinbase
			}
		}
	}

	// Validates PRE-PREPARE message justification
	if preprepare.Round.Uint64() > 0 {
		if err := isJustified(preprepare.Sequence, preprepare.Round, preprepare.Proposal, preprepare.JustificationRoundChanges, preprepare.JustificationPrepares, c.QuorumSize(), c.valSet); err != nil {
			logger.Warn("[Consensus]: Invalid PRE-PREPARE message justification", "err", err)
			return errInvalidPreparedBlock
		}
	}

	// Validates PRE-PREPARE block proposal we received
	if duration, err := c.backend.Verify(preprepare.Proposal); err != nil {
		// if it's a future block, we will handle it again after the duration
		if err == consensus.ErrFutureBlock {
			logger.Warn("[Consensus]: PRE-PREPARE block proposal is in the future (will be treated again later)", "duration", duration)

			// start a timer to re-input PRE-PREPARE message as a backlog event
			c.stopFuturePreprepareTimer()
			c.futurePreprepareTimer = time.AfterFunc(duration, func() {
				_, validator := c.valSet.GetByAddress(preprepare.Source())
				// Charge this re-injected PRE-PREPARE its encoded size in case it
				// ends up re-backlogged; this is a one-shot timer, not a hot path.
				size := 0
				if encoded, err := rlp.EncodeToBytes(preprepare); err == nil {
					size = len(encoded)
				}
				c.sendEvent(backlogEvent{
					src:  validator,
					msg:  preprepare,
					size: size,
				})
			})
		} else {
			logger.Warn("[Consensus]: Invalid PRE-PREPARE block proposal", "err", err)
		}

		return err
	}

	// Here is about to accept the PRE-PREPARE
	if c.state == StateAcceptRequest {
		c.logger.Trace("IBFT: accepted PRE-PREPARE message")

		// Update consensus timestamp
		c.consensusTimestamp = time.Now()

		// Update current state
		c.current.SetPreprepare(preprepare)
		c.setState(StatePreprepared)

		c.cleanLogger.Info("[Consensus]: <- Received PRE-PREPARE message from proposer", "author", preprepare.Source())

		// Broadcast prepare message to other validators
		c.broadcastPrepare()
	}

	return nil
}
