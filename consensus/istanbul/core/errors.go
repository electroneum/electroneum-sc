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

import "errors"

var (
	// errNotFromProposer is returned when received message is supposed to be from
	// proposer.
	errNotFromProposer = errors.New("message does not come from proposer")
	// errFutureMessage is returned when current view is earlier than the
	// view of the received message.
	errFutureMessage = errors.New("future message")
	// errOldMessage is returned when the received message's view is earlier
	// than current view.
	errOldMessage = errors.New("old message")
	// errInvalidMessage is returned when the message is malformed.
	errInvalidMessage = errors.New("invalid message")
	// errInvalidSigner is returned when the message is signed by a validator different than message sender
	errInvalidSigner = errors.New("message not signed by the sender")
	// errInvalidCommittedSeal is returned when the committed seal embedded in a
	// COMMIT message does not recover to the sender over the proposal digest.
	errInvalidCommittedSeal = errors.New("invalid committed seal")
	// errInvalidPreparedBlock is returned when prepared block is not validated in round change messages
	errInvalidPreparedBlock = errors.New("invalid prepared block in round change messages")
	// errInvalidBlockCoinbase is returned when the block's coinbase does not match the PRE-PREPARE message source
	errInvalidBlockCoinbase = errors.New("block coinbase does not match PRE-PREPARE source")
	// errInvalidProposalNumber is returned when a PRE-PREPARE's block isn't for the sequence the message is for
	errInvalidProposalNumber = errors.New("proposal number does not match PRE-PREPARE sequence")
	// errConflictingRoundChange is returned when a validator sends a second ROUND-CHANGE for a
	// round that claims something different was prepared than its first one did
	errConflictingRoundChange = errors.New("conflicting ROUND-CHANGE from the same validator for this round")
)
