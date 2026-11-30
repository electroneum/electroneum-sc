// Copyright 2018 The go-ethereum Authors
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

package miner

import (
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/electroneum/electroneum-sc/accounts"
	"github.com/electroneum/electroneum-sc/accounts/abi"
	"github.com/electroneum/electroneum-sc/common"
	"github.com/electroneum/electroneum-sc/common/hexutil"
	"github.com/electroneum/electroneum-sc/consensus"
	"github.com/electroneum/electroneum-sc/consensus/clique"
	"github.com/electroneum/electroneum-sc/consensus/ethash"
	"github.com/electroneum/electroneum-sc/consensus/misc"
	"github.com/electroneum/electroneum-sc/contracts/prioritytransactors"
	"github.com/electroneum/electroneum-sc/core"
	"github.com/electroneum/electroneum-sc/core/rawdb"
	"github.com/electroneum/electroneum-sc/core/state"
	"github.com/electroneum/electroneum-sc/core/types"
	"github.com/electroneum/electroneum-sc/core/vm"
	"github.com/electroneum/electroneum-sc/crypto"
	"github.com/electroneum/electroneum-sc/ethdb"
	"github.com/electroneum/electroneum-sc/event"
	"github.com/electroneum/electroneum-sc/params"
)

const (
	// testCode is the testing contract binary code which will initialises some
	// variables in constructor
	testCode = "0x60806040527fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0060005534801561003457600080fd5b5060fc806100436000396000f3fe6080604052348015600f57600080fd5b506004361060325760003560e01c80630c4dae8814603757806398a213cf146053575b600080fd5b603d607e565b6040518082815260200191505060405180910390f35b607c60048036036020811015606757600080fd5b81019080803590602001909291905050506084565b005b60005481565b806000819055507fe9e44f9f7da8c559de847a3232b57364adc0354f15a2cd8dc636d54396f9587a6000546040518082815260200191505060405180910390a15056fea265627a7a723058208ae31d9424f2d0bc2a3da1a5dd659db2d71ec322a17db8f87e19e209e3a1ff4a64736f6c634300050a0032"

	// testGas is the gas required for contract deployment.
	testGas = 144109
)

var (
	// Test chain configurations
	testTxPoolConfig  core.TxPoolConfig
	ethashChainConfig *params.ChainConfig
	cliqueChainConfig *params.ChainConfig

	// Test accounts
	testBankKey, _  = crypto.GenerateKey()
	testBankAddress = crypto.PubkeyToAddress(testBankKey.PublicKey)
	testBankFunds   = big.NewInt(1000000000000000000)

	testUserKey, _  = crypto.GenerateKey()
	testUserAddress = crypto.PubkeyToAddress(testUserKey.PublicKey)

	// Test transactions
	pendingTxs []*types.Transaction
	newTxs     []*types.Transaction

	testConfig = &Config{
		Recommit: time.Second,
		GasCeil:  params.GenesisGasLimit,
	}
)

func init() {
	testTxPoolConfig = core.DefaultTxPoolConfig
	testTxPoolConfig.Journal = ""
	ethashChainConfig = new(params.ChainConfig)
	*ethashChainConfig = *params.TestChainConfig
	cliqueChainConfig = new(params.ChainConfig)
	*cliqueChainConfig = *params.TestChainConfig
	cliqueChainConfig.Clique = &params.CliqueConfig{
		Period: 10,
		Epoch:  30000,
	}

	signer := types.LatestSigner(params.TestChainConfig)
	tx1 := types.MustSignNewTx(testBankKey, signer, &types.AccessListTx{
		ChainID:  params.TestChainConfig.ChainID,
		Nonce:    0,
		To:       &testUserAddress,
		Value:    big.NewInt(1000),
		Gas:      params.TxGas,
		GasPrice: big.NewInt(params.InitialBaseFee),
	})
	pendingTxs = append(pendingTxs, tx1)

	tx2 := types.MustSignNewTx(testBankKey, signer, &types.LegacyTx{
		Nonce:    1,
		To:       &testUserAddress,
		Value:    big.NewInt(1000),
		Gas:      params.TxGas,
		GasPrice: big.NewInt(params.InitialBaseFee),
	})
	newTxs = append(newTxs, tx2)
}

// testWorkerBackend implements worker.Backend interfaces and wraps all information needed during the testing.
type testWorkerBackend struct {
	db         ethdb.Database
	txPool     *core.TxPool
	chain      *core.BlockChain
	genesis    *core.Genesis
	uncleBlock *types.Block
}

func newTestWorkerBackend(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine, db ethdb.Database, n int) *testWorkerBackend {
	var gspec = core.Genesis{
		Config: chainConfig,
		Alloc:  core.GenesisAlloc{testBankAddress: {Balance: testBankFunds}},
	}

	switch e := engine.(type) {
	case *clique.Clique:
		gspec.ExtraData = make([]byte, 32+common.AddressLength+crypto.SignatureLength)
		copy(gspec.ExtraData[32:32+common.AddressLength], testBankAddress.Bytes())
		e.Authorize(testBankAddress, func(account accounts.Account, s string, data []byte) ([]byte, error) {
			return crypto.Sign(crypto.Keccak256(data), testBankKey)
		})
	case *ethash.Ethash:
	default:
		t.Fatalf("unexpected consensus engine type: %T", engine)
	}
	genesis := gspec.MustCommit(db)

	chain, _ := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, gspec.Config, engine, vm.Config{}, nil, nil)
	txpool := core.NewTxPool(testTxPoolConfig, chainConfig, chain)

	// Generate a small n-block chain and an uncle block for it
	if n > 0 {
		blocks, _ := core.GenerateChain(chainConfig, genesis, engine, db, n, func(i int, gen *core.BlockGen) {
			gen.SetCoinbase(testBankAddress)
		})
		if _, err := chain.InsertChain(blocks); err != nil {
			t.Fatalf("failed to insert origin chain: %v", err)
		}
	}
	parent := genesis
	if n > 0 {
		parent = chain.GetBlockByHash(chain.CurrentBlock().ParentHash())
	}
	blocks, _ := core.GenerateChain(chainConfig, parent, engine, db, 1, func(i int, gen *core.BlockGen) {
		gen.SetCoinbase(testUserAddress)
	})

	return &testWorkerBackend{
		db:         db,
		chain:      chain,
		txPool:     txpool,
		genesis:    &gspec,
		uncleBlock: blocks[0],
	}
}

func (b *testWorkerBackend) BlockChain() *core.BlockChain { return b.chain }
func (b *testWorkerBackend) TxPool() *core.TxPool         { return b.txPool }
func (b *testWorkerBackend) StateAtBlock(block *types.Block, reexec uint64, base *state.StateDB, checkLive bool, preferDisk bool) (statedb *state.StateDB, err error) {
	return nil, errors.New("not supported")
}

func (b *testWorkerBackend) newRandomUncle() *types.Block {
	var parent *types.Block
	cur := b.chain.CurrentBlock()
	if cur.NumberU64() == 0 {
		parent = b.chain.Genesis()
	} else {
		parent = b.chain.GetBlockByHash(b.chain.CurrentBlock().ParentHash())
	}
	blocks, _ := core.GenerateChain(b.chain.Config(), parent, b.chain.Engine(), b.db, 1, func(i int, gen *core.BlockGen) {
		var addr = make([]byte, common.AddressLength)
		rand.Read(addr)
		gen.SetCoinbase(common.BytesToAddress(addr))
	})
	return blocks[0]
}

func (b *testWorkerBackend) newRandomTx(creation bool) *types.Transaction {
	var tx *types.Transaction
	gasPrice := big.NewInt(10 * params.InitialBaseFee)
	if creation {
		tx, _ = types.SignTx(types.NewContractCreation(b.txPool.Nonce(testBankAddress), big.NewInt(0), testGas, gasPrice, common.FromHex(testCode)), types.HomesteadSigner{}, testBankKey)
	} else {
		tx, _ = types.SignTx(types.NewTransaction(b.txPool.Nonce(testBankAddress), testUserAddress, big.NewInt(1000), params.TxGas, gasPrice, nil), types.HomesteadSigner{}, testBankKey)
	}
	return tx
}

func newTestWorker(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine, db ethdb.Database, blocks int) (*worker, *testWorkerBackend) {
	backend := newTestWorkerBackend(t, chainConfig, engine, db, blocks)
	backend.txPool.AddLocals(pendingTxs)
	w := newWorker(testConfig, chainConfig, engine, backend, new(event.TypeMux), nil, false)
	w.setEtherbase(testBankAddress)
	return w, backend
}

func TestGenerateBlockAndImportEthash(t *testing.T) {
	testGenerateBlockAndImport(t, false)
}

func TestGenerateBlockAndImportClique(t *testing.T) {
	testGenerateBlockAndImport(t, true)
}

func testGenerateBlockAndImport(t *testing.T, isClique bool) {
	var (
		engine      consensus.Engine
		chainConfig *params.ChainConfig
		db          = rawdb.NewMemoryDatabase()
	)
	if isClique {
		chainConfig = params.AllCliqueProtocolChanges
		chainConfig.Clique = &params.CliqueConfig{Period: 1, Epoch: 30000}
		engine = clique.New(chainConfig.Clique, db)
	} else {
		chainConfig = params.AllEthashProtocolChanges
		engine = ethash.NewFaker()
	}

	chainConfig.LondonBlock = big.NewInt(0)
	w, b := newTestWorker(t, chainConfig, engine, db, 0)
	defer w.close()

	// This test chain imports the mined blocks.
	db2 := rawdb.NewMemoryDatabase()
	b.genesis.MustCommit(db2)
	chain, _ := core.NewBlockChain(db2, nil, b.chain.Config(), engine, vm.Config{}, nil, nil)
	defer chain.Stop()

	// Ignore empty commit here for less noise.
	w.skipSealHook = func(task *task) bool {
		return len(task.receipts) == 0
	}

	// Wait for mined blocks.
	sub := w.mux.Subscribe(core.NewMinedBlockEvent{})
	defer sub.Unsubscribe()

	// Start mining!
	w.start()

	for i := 0; i < 5; i++ {
		b.txPool.AddLocal(b.newRandomTx(true))
		b.txPool.AddLocal(b.newRandomTx(false))
		w.postSideBlock(core.ChainSideEvent{Block: b.newRandomUncle()})
		w.postSideBlock(core.ChainSideEvent{Block: b.newRandomUncle()})

		select {
		case ev := <-sub.Chan():
			block := ev.Data.(core.NewMinedBlockEvent).Block
			if _, err := chain.InsertChain([]*types.Block{block}); err != nil {
				t.Fatalf("failed to insert new mined block %d: %v", block.NumberU64(), err)
			}
		case <-time.After(3 * time.Second): // Worker needs 1s to include new changes.
			t.Fatalf("timeout")
		}
	}
}

func TestEmptyWorkEthash(t *testing.T) {
	testEmptyWork(t, ethashChainConfig, ethash.NewFaker())
}
func TestEmptyWorkClique(t *testing.T) {
	testEmptyWork(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testEmptyWork(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	var (
		taskIndex int
		taskCh    = make(chan struct{}, 2)
	)
	checkEqual := func(t *testing.T, task *task, index int) {
		// The first empty work without any txs included
		receiptLen, balance := 0, big.NewInt(0)
		if index == 1 {
			// The second full work with 1 tx included
			receiptLen, balance = 1, big.NewInt(1000)
		}
		if len(task.receipts) != receiptLen {
			t.Fatalf("receipt number mismatch: have %d, want %d", len(task.receipts), receiptLen)
		}
		if task.state.GetBalance(testUserAddress).Cmp(balance) != 0 {
			t.Fatalf("account balance mismatch: have %d, want %d", task.state.GetBalance(testUserAddress), balance)
		}
	}
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			checkEqual(t, task, taskIndex)
			taskIndex += 1
			taskCh <- struct{}{}
		}
	}
	w.skipSealHook = func(task *task) bool { return true }
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	w.start() // Start mining!
	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(3 * time.Second).C:
			t.Error("new task timeout")
		}
	}
}

func TestStreamUncleBlock(t *testing.T) {
	ethash := ethash.NewFaker()
	defer ethash.Close()

	w, b := newTestWorker(t, ethashChainConfig, ethash, rawdb.NewMemoryDatabase(), 1)
	defer w.close()

	var taskCh = make(chan struct{})

	taskIndex := 0
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 2 {
			// The first task is an empty task, the second
			// one has 1 pending tx, the third one has 1 tx
			// and 1 uncle.
			if taskIndex == 2 {
				have := task.block.Header().UncleHash
				want := types.CalcUncleHash([]*types.Header{b.uncleBlock.Header()})
				if have != want {
					t.Errorf("uncle hash mismatch: have %s, want %s", have.Hex(), want.Hex())
				}
			}
			taskCh <- struct{}{}
			taskIndex += 1
		}
	}
	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	w.start()

	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(time.Second).C:
			t.Error("new task timeout")
		}
	}

	w.postSideBlock(core.ChainSideEvent{Block: b.uncleBlock})

	select {
	case <-taskCh:
	case <-time.NewTimer(time.Second).C:
		t.Error("new task timeout")
	}
}

func TestRegenerateMiningBlockEthash(t *testing.T) {
	testRegenerateMiningBlock(t, ethashChainConfig, ethash.NewFaker())
}

func TestRegenerateMiningBlockClique(t *testing.T) {
	testRegenerateMiningBlock(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testRegenerateMiningBlock(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	var taskCh = make(chan struct{}, 3)

	taskIndex := 0
	w.newTaskHook = func(task *task) {
		if task.block.NumberU64() == 1 {
			// The first task is an empty task, the second
			// one has 1 pending tx, the third one has 2 txs
			if taskIndex == 2 {
				receiptLen, balance := 2, big.NewInt(2000)
				if len(task.receipts) != receiptLen {
					t.Errorf("receipt number mismatch: have %d, want %d", len(task.receipts), receiptLen)
				}
				if task.state.GetBalance(testUserAddress).Cmp(balance) != 0 {
					t.Errorf("account balance mismatch: have %d, want %d", task.state.GetBalance(testUserAddress), balance)
				}
			}
			taskCh <- struct{}{}
			taskIndex += 1
		}
	}
	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}

	w.start()
	// Ignore the first two works
	for i := 0; i < 2; i += 1 {
		select {
		case <-taskCh:
		case <-time.NewTimer(time.Second).C:
			t.Error("new task timeout")
		}
	}
	b.txPool.AddLocals(newTxs)
	time.Sleep(time.Second)

	select {
	case <-taskCh:
	case <-time.NewTimer(time.Second).C:
		t.Error("new task timeout")
	}
}

func TestAdjustIntervalEthash(t *testing.T) {
	testAdjustInterval(t, ethashChainConfig, ethash.NewFaker())
}

func TestAdjustIntervalClique(t *testing.T) {
	testAdjustInterval(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()))
}

func testAdjustInterval(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine) {
	defer engine.Close()

	w, _ := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	var (
		progress = make(chan struct{}, 10)
		result   = make([]float64, 0, 10)
		index    = 0
		start    uint32
	)
	w.resubmitHook = func(minInterval time.Duration, recommitInterval time.Duration) {
		// Short circuit if interval checking hasn't started.
		if atomic.LoadUint32(&start) == 0 {
			return
		}
		var wantMinInterval, wantRecommitInterval time.Duration

		switch index {
		case 0:
			wantMinInterval, wantRecommitInterval = 3*time.Second, 3*time.Second
		case 1:
			origin := float64(3 * time.Second.Nanoseconds())
			estimate := origin*(1-intervalAdjustRatio) + intervalAdjustRatio*(origin/0.8+intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 3*time.Second, time.Duration(estimate)*time.Nanosecond
		case 2:
			estimate := result[index-1]
			min := float64(3 * time.Second.Nanoseconds())
			estimate = estimate*(1-intervalAdjustRatio) + intervalAdjustRatio*(min-intervalAdjustBias)
			wantMinInterval, wantRecommitInterval = 3*time.Second, time.Duration(estimate)*time.Nanosecond
		case 3:
			wantMinInterval, wantRecommitInterval = time.Second, time.Second
		}

		// Check interval
		if minInterval != wantMinInterval {
			t.Errorf("resubmit min interval mismatch: have %v, want %v ", minInterval, wantMinInterval)
		}
		if recommitInterval != wantRecommitInterval {
			t.Errorf("resubmit interval mismatch: have %v, want %v", recommitInterval, wantRecommitInterval)
		}
		result = append(result, float64(recommitInterval.Nanoseconds()))
		index += 1
		progress <- struct{}{}
	}
	w.start()

	time.Sleep(time.Second) // Ensure two tasks have been summitted due to start opt
	atomic.StoreUint32(&start, 1)

	w.setRecommitInterval(3 * time.Second)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: true, ratio: 0.8}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.resubmitAdjustCh <- &intervalAdjust{inc: false}
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}

	w.setRecommitInterval(500 * time.Millisecond)
	select {
	case <-progress:
	case <-time.NewTimer(time.Second).C:
		t.Error("interval reset timeout")
	}
}

func TestGetSealingWorkEthash(t *testing.T) {
	testGetSealingWork(t, ethashChainConfig, ethash.NewFaker(), false)
}

func TestGetSealingWorkClique(t *testing.T) {
	testGetSealingWork(t, cliqueChainConfig, clique.New(cliqueChainConfig.Clique, rawdb.NewMemoryDatabase()), false)
}

func TestGetSealingWorkPostMerge(t *testing.T) {
	local := new(params.ChainConfig)
	*local = *ethashChainConfig
	local.TerminalTotalDifficulty = big.NewInt(0)
	testGetSealingWork(t, local, ethash.NewFaker(), true)
}

// TestCommitTransactionsRefreshesPriorityCache verifies that when a transaction
// targeting the priority transactors contract is successfully committed, the
// worker refreshes the priority transactors cache from state. This prevents a
// miner/validator divergence where the miner uses a stale whitelist snapshot.
func TestCommitTransactionsRefreshesPriorityCache(t *testing.T) {
	// --- Setup chain config with priority contract ---
	priorityContractAddr := common.HexToAddress("0x9999999999999999999999999999999999999999")

	chainConfig := new(params.ChainConfig)
	*chainConfig = *params.AllEthashProtocolChanges
	chainConfig.LondonBlock = big.NewInt(0)
	chainConfig.PriorityTransactorsContractAddress = priorityContractAddr

	engine := ethash.NewFaker()
	defer engine.Close()
	db := rawdb.NewMemoryDatabase()

	// EVM bytecode that returns an empty getTransactors() response:
	// PUSH1 0x20, PUSH1 0x00, MSTORE (mem[0]=0x20), PUSH1 0x40, PUSH1 0x00, RETURN
	emptyContractCode := common.FromHex("602060005260406000f3")

	senderKey, _ := crypto.GenerateKey()
	senderAddr := crypto.PubkeyToAddress(senderKey.PublicKey)

	gspec := core.Genesis{
		Config: chainConfig,
		Alloc: core.GenesisAlloc{
			senderAddr:           {Balance: big.NewInt(1e18)},
			priorityContractAddr: {Code: emptyContractCode, Balance: big.NewInt(0)},
		},
	}
	genesis := gspec.MustCommit(db)
	chain, _ := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, chainConfig, engine, vm.Config{}, nil, nil)
	defer chain.Stop()

	// --- Build a priority key that we'll pre-seed into the cache ---
	priorityKey, _ := crypto.GenerateKey()
	priorityPubBytes := crypto.FromECDSAPub(&priorityKey.PublicKey)
	priorityPubKey := common.BytesToPublicKey(priorityPubBytes)

	// --- Set up the worker (minimal, just needs chain + chainConfig) ---
	w := &worker{
		chain:       chain,
		chainConfig: chainConfig,
	}

	// --- Build the environment ---
	signer := types.LatestSigner(chainConfig)
	statedb, _ := chain.StateAt(genesis.Root())

	// Pre-seed the cache with our priority key (simulating it was valid before this block)
	statedb.SetPriorityTransactors(common.PriorityTransactorMap{
		priorityPubKey: {IsGasPriceWaiver: true, EntityName: "TestEntity"},
	})

	// Verify the key is present before the transaction
	if _, found := statedb.GetPriorityTransactorByKey(priorityPubKey); !found {
		t.Fatal("priority key should be present in cache before commitTransactions")
	}

	header := &types.Header{
		Number:     big.NewInt(1),
		GasLimit:   8_000_000,
		BaseFee:    big.NewInt(params.InitialBaseFee),
		ParentHash: genesis.Hash(),
		Difficulty: big.NewInt(1),
		Time:       uint64(time.Now().Unix()),
	}

	env := &environment{
		signer:   signer,
		state:    statedb,
		header:   header,
		gasPool:  new(core.GasPool).AddGas(header.GasLimit),
		txs:      make([]*types.Transaction, 0),
		receipts: make([]*types.Receipt, 0),
	}

	// --- Create a tx targeting the priority contract address ---
	// This simulates a whitelist modification (e.g., revoking a key).
	// The contract returns an empty list, so after refresh, the key should be gone.
	tx, _ := types.SignNewTx(senderKey, signer, &types.DynamicFeeTx{
		ChainID:   chainConfig.ChainID,
		Nonce:     0,
		GasTipCap: big.NewInt(params.InitialBaseFee),
		GasFeeCap: big.NewInt(params.InitialBaseFee * 2),
		Gas:       100_000,
		To:        &priorityContractAddr,
		Value:     big.NewInt(0),
		Data:      []byte{},
	})

	txsMap := map[common.Address]types.Transactions{senderAddr: {tx}}
	txsByPrice := types.NewTransactionsByPriceAndNonce(signer, txsMap, header.BaseFee)

	// --- Execute ---
	if err := w.commitTransactions(env, txsByPrice, nil); err != nil {
		t.Fatalf("commitTransactions failed: %v", err)
	}

	if len(env.txs) != 1 {
		t.Fatalf("expected 1 committed tx, got %d", len(env.txs))
	}

	// --- Verify the priority cache was refreshed ---
	// The contract returns an empty list, so the key should no longer be in the cache.
	if _, found := statedb.GetPriorityTransactorByKey(priorityPubKey); found {
		t.Fatal("priority key should have been removed from cache after contract-targeting tx, but it is still present (stale cache)")
	}
}

func testGetSealingWork(t *testing.T, chainConfig *params.ChainConfig, engine consensus.Engine, postMerge bool) {
	defer engine.Close()

	w, b := newTestWorker(t, chainConfig, engine, rawdb.NewMemoryDatabase(), 0)
	defer w.close()

	w.setExtra([]byte{0x01, 0x02})
	w.postSideBlock(core.ChainSideEvent{Block: b.uncleBlock})

	w.skipSealHook = func(task *task) bool {
		return true
	}
	w.fullTaskHook = func() {
		time.Sleep(100 * time.Millisecond)
	}
	timestamp := uint64(time.Now().Unix())
	assertBlock := func(block *types.Block, number uint64, coinbase common.Address, random common.Hash) {
		if block.Time() != timestamp {
			// Sometime the timestamp will be mutated if the timestamp
			// is even smaller than parent block's. It's OK.
			t.Logf("Invalid timestamp, want %d, get %d", timestamp, block.Time())
		}
		if len(block.Uncles()) != 0 {
			t.Error("Unexpected uncle block")
		}
		_, isClique := engine.(*clique.Clique)
		if !isClique {
			if len(block.Extra()) != 0 {
				t.Error("Unexpected extra field")
			}
			if block.Coinbase() != coinbase {
				t.Errorf("Unexpected coinbase got %x want %x", block.Coinbase(), coinbase)
			}
		} else {
			if block.Coinbase() != (common.Address{}) {
				t.Error("Unexpected coinbase")
			}
		}
		if !isClique {
			if block.MixDigest() != random {
				t.Error("Unexpected mix digest")
			}
		}
		if block.Nonce() != 0 {
			t.Error("Unexpected block nonce")
		}
		if block.NumberU64() != number {
			t.Errorf("Mismatched block number, want %d got %d", number, block.NumberU64())
		}
	}
	var cases = []struct {
		parent       common.Hash
		coinbase     common.Address
		random       common.Hash
		expectNumber uint64
		expectErr    bool
	}{
		{
			b.chain.Genesis().Hash(),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			uint64(1),
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.Address{},
			common.HexToHash("0xcafebabe"),
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			b.chain.CurrentBlock().Hash(),
			common.Address{},
			common.Hash{},
			b.chain.CurrentBlock().NumberU64() + 1,
			false,
		},
		{
			common.HexToHash("0xdeadbeef"),
			common.HexToAddress("0xdeadbeef"),
			common.HexToHash("0xcafebabe"),
			0,
			true,
		},
	}

	// This API should work even when the automatic sealing is not enabled
	for _, c := range cases {
		resChan, errChan, _ := w.getSealingBlock(c.parent, timestamp, c.coinbase, c.random, false)
		block := <-resChan
		err := <-errChan
		if c.expectErr {
			if err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error %v", err)
			}
			assertBlock(block, c.expectNumber, c.coinbase, c.random)
		}
	}

	// This API should work even when the automatic sealing is enabled
	w.start()
	for _, c := range cases {
		resChan, errChan, _ := w.getSealingBlock(c.parent, timestamp, c.coinbase, c.random, false)
		block := <-resChan
		err := <-errChan
		if c.expectErr {
			if err == nil {
				t.Error("Expect error but get nil")
			}
		} else {
			if err != nil {
				t.Errorf("Unexpected error %v", err)
			}
			assertBlock(block, c.expectNumber, c.coinbase, c.random)
		}
	}
}

// refreshCounter counts priority transactor refreshes: calls the contract
// makes to itself, which is how core reads the list.
type refreshCounter struct {
	contract common.Address
	calls    int
}

func (c *refreshCounter) CaptureTxStart(uint64) {}
func (c *refreshCounter) CaptureTxEnd(uint64)   {}
func (c *refreshCounter) CaptureStart(*vm.EVM, common.Address, common.Address, bool, []byte, uint64, *big.Int) {
}
func (c *refreshCounter) CaptureEnd([]byte, uint64, time.Duration, error) {}
func (c *refreshCounter) CaptureEnter(op vm.OpCode, from, to common.Address, _ []byte, _ uint64, _ *big.Int) {
	if op == vm.STATICCALL && from == c.contract && to == c.contract {
		c.calls++
	}
}
func (c *refreshCounter) CaptureExit([]byte, uint64, error) {}
func (c *refreshCounter) CaptureState(uint64, vm.OpCode, uint64, uint64, *vm.ScopeContext, []byte, int, error) {
}
func (c *refreshCounter) CaptureFault(uint64, vm.OpCode, uint64, uint64, *vm.ScopeContext, int, error) {
}

// The miner reads the priority transactors once at the start of a block and
// once after each transaction to their contract, the same as block processing.
// core.ApplyTransaction does the per-transaction read, so the worker mustn't
// read the list a second time.
func TestCommitTransactionsRefreshesPriorityOncePerTx(t *testing.T) {
	contract := common.HexToAddress("0x9999999999999999999999999999999999999999")
	chainConfig := new(params.ChainConfig)
	*chainConfig = *params.AllEthashProtocolChanges
	chainConfig.LondonBlock = big.NewInt(0)
	chainConfig.PriorityTransactorsContractAddress = contract

	engine := ethash.NewFaker()
	defer engine.Close()
	db := rawdb.NewMemoryDatabase()
	senderKey, _ := crypto.GenerateKey()
	sender := crypto.PubkeyToAddress(senderKey.PublicKey)
	gspec := core.Genesis{
		Config: chainConfig,
		Alloc: core.GenesisAlloc{
			sender:   {Balance: big.NewInt(1e18)},
			contract: {Code: common.FromHex("602060005260406000f3"), Balance: big.NewInt(0)}, // empty getTransactors() list
		},
	}
	genesis := gspec.MustCommit(db)
	counter := &refreshCounter{contract: contract}
	chain, _ := core.NewBlockChain(db, &core.CacheConfig{TrieDirtyDisabled: true}, chainConfig, engine, vm.Config{Debug: true, Tracer: counter}, nil, nil)
	defer chain.Stop()

	w := &worker{chain: chain, chainConfig: chainConfig}
	signer := types.LatestSigner(chainConfig)
	header := &types.Header{
		Number:     big.NewInt(1),
		GasLimit:   8_000_000,
		BaseFee:    big.NewInt(params.InitialBaseFee),
		ParentHash: genesis.Hash(),
		Difficulty: big.NewInt(1),
		Time:       uint64(time.Now().Unix()),
	}
	env, err := w.makeEnv(genesis, header, common.Address{})
	if err != nil {
		t.Fatal(err)
	}
	defer env.discard()
	const n = 3
	var txs types.Transactions
	for i := uint64(0); i < n; i++ {
		tx, _ := types.SignNewTx(senderKey, signer, &types.DynamicFeeTx{
			ChainID:   chainConfig.ChainID,
			Nonce:     i,
			GasTipCap: big.NewInt(params.InitialBaseFee),
			GasFeeCap: big.NewInt(params.InitialBaseFee * 2),
			Gas:       100_000,
			To:        &contract,
		})
		txs = append(txs, tx)
	}
	byPrice := types.NewTransactionsByPriceAndNonce(signer, map[common.Address]types.Transactions{sender: txs}, header.BaseFee)
	if err := w.commitTransactions(env, byPrice, nil); err != nil {
		t.Fatal(err)
	}
	if len(env.txs) != n {
		t.Fatalf("committed %d txs, want %d", len(env.txs), n)
	}
	if counter.calls != 1+n {
		t.Fatalf("read the priority transactors %d times, want %d (once per block and once per tx to the contract)", counter.calls, 1+n)
	}
}

// priorityListContract is a priority transactors contract whose getTransactors
// returns lists[0] while slot 0 is zero and lists[1] otherwise. Sent a 32-byte
// word, it stores the word in slot 0. Sent 33 bytes, it stores it and reverts.
func priorityListContract(lists [2][]byte) []byte {
	const (
		get    = 0x16
		second = 0x2c
		set    = 0x3c
		revert = 0x44
		data   = 0x50 // lists[0] then lists[1]
	)
	ret := func(off, n int) []byte { // RETURN code[off:off+n]
		return []byte{
			byte(vm.PUSH2), byte(n >> 8), byte(n), byte(vm.PUSH2), byte(off >> 8), byte(off), byte(vm.PUSH1), 0, byte(vm.CODECOPY),
			byte(vm.PUSH2), byte(n >> 8), byte(n), byte(vm.PUSH1), 0, byte(vm.RETURN),
		}
	}
	code := []byte{
		byte(vm.CALLDATASIZE), byte(vm.PUSH1), 4, byte(vm.EQ), byte(vm.PUSH1), get, byte(vm.JUMPI),
		byte(vm.CALLDATASIZE), byte(vm.PUSH1), 32, byte(vm.EQ), byte(vm.PUSH1), set, byte(vm.JUMPI),
		byte(vm.CALLDATASIZE), byte(vm.PUSH1), 33, byte(vm.EQ), byte(vm.PUSH1), revert, byte(vm.JUMPI),
		byte(vm.STOP),
		byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.SLOAD), byte(vm.PUSH1), second, byte(vm.JUMPI),
	}
	code = append(code, ret(data, len(lists[0]))...)
	code = append(code, byte(vm.JUMPDEST))
	code = append(code, ret(data+len(lists[0]), len(lists[1]))...)
	code = append(code,
		byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.CALLDATALOAD), byte(vm.PUSH1), 0, byte(vm.SSTORE), byte(vm.STOP),
		byte(vm.JUMPDEST), byte(vm.PUSH1), 0, byte(vm.CALLDATALOAD), byte(vm.PUSH1), 0, byte(vm.SSTORE),
		byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.REVERT),
	)
	if len(code) != data {
		panic("priorityListContract: layout changed, fix the offsets")
	}
	for _, at := range []int{get, second, set, revert} {
		if code[at] != byte(vm.JUMPDEST) {
			panic("priorityListContract: layout changed, fix the offsets")
		}
	}
	return append(append(code, lists[0]...), lists[1]...)
}

// forwarderContract passes its calldata on to target.
func forwarderContract(target common.Address) []byte {
	code := []byte{
		byte(vm.CALLDATASIZE), byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.CALLDATACOPY),
		byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.CALLDATASIZE), byte(vm.PUSH1), 0, byte(vm.PUSH1), 0, byte(vm.PUSH20),
	}
	code = append(code, target.Bytes()...)
	return append(code, byte(vm.GAS), byte(vm.CALL), byte(vm.POP), byte(vm.STOP))
}

// The miner has to see the priority transactors exactly as block processing
// does at every point in a block, or it seals blocks the validators reject.
// Block processing reads the list at the start of the block and again after
// every transaction sent to the contract, even one that reverts. A change made
// through another contract only shows up at the next read.
func TestCommitTransactionsFollowsPriorityListChanges(t *testing.T) {
	var (
		contract  = common.HexToAddress("0x9999999999999999999999999999999999999999")
		forwarder = common.HexToAddress("0x8888888888888888888888888888888888888888")
		coinbase  = common.HexToAddress("0x7777777777777777777777777777777777777777")
		recipient = common.HexToAddress("0x6666666666666666666666666666666666666666")
	)
	chainConfig := new(params.ChainConfig)
	*chainConfig = *params.AllEthashProtocolChanges
	chainConfig.LondonBlock = big.NewInt(0)
	chainConfig.PriorityTransactorsContractAddress = contract

	priorityKey, _ := crypto.GenerateKey()
	contractABI, err := abi.JSON(strings.NewReader(prioritytransactors.ETNPriorityTransactorsInterfaceMetaData.ABI))
	if err != nil {
		t.Fatal(err)
	}
	outputs := contractABI.Methods["getTransactors"].Outputs
	unlisted, err := outputs.Pack([]prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta{})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := outputs.Pack([]prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta{{
		PublicKey: hexutil.Encode(crypto.FromECDSAPub(&priorityKey.PublicKey)),
		Name:      "test",
	}})
	if err != nil {
		t.Fatal(err)
	}

	word := func(v byte) []byte { return common.LeftPadBytes([]byte{v}, 32) }
	reverting := append(word(0), 0)
	// A step with no to is a priority tx signed with priorityKey.
	steps := []struct {
		to   *common.Address
		data []byte
		want bool // the miner includes it
	}{
		{want: true}, // listed at genesis
		{to: &contract, data: word(0), want: true}, // unlist
		{want: false}, // unlisted
		{to: &forwarder, data: word(1), want: true}, // list again, through another contract
		{want: false}, // still unlisted, nothing has read the list since
		{to: &contract, data: reverting, want: true}, // reverts, but the list is read again
		{want: true}, // listed
		{to: &forwarder, data: word(0), want: true}, // unlist, through another contract
		{want: true}, // still listed, nothing has read the list since
		{to: &contract, data: reverting, want: true}, // reverts, but the list is read again
		{want: false}, // unlisted
	}

	alloc := core.GenesisAlloc{
		contract: {
			Code:    priorityListContract([2][]byte{unlisted, listed}),
			Storage: map[common.Hash]common.Hash{{}: common.BigToHash(common.Big1)},
			Balance: big.NewInt(0),
		},
		forwarder: {Code: forwarderContract(contract), Balance: big.NewInt(0)},
	}
	keys := make([]*ecdsa.PrivateKey, len(steps))
	for i := range steps {
		keys[i], _ = crypto.GenerateKey()
		alloc[crypto.PubkeyToAddress(keys[i].PublicKey)] = core.GenesisAccount{Balance: big.NewInt(params.Ether)}
	}
	gspec := &core.Genesis{Config: chainConfig, Alloc: alloc, GasLimit: 10_000_000}
	newChain := func() *core.BlockChain {
		db := rawdb.NewMemoryDatabase()
		gspec.MustCommit(db)
		chain, err := core.NewBlockChain(db, nil, chainConfig, ethash.NewFaker(), vm.Config{}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(chain.Stop)
		return chain
	}
	chain := newChain()
	genesis := chain.Genesis()

	signer := types.LatestSigner(chainConfig)
	txs := make([]*types.Transaction, len(steps))
	stepOf := make(map[common.Hash]int)
	pending := make(map[common.Address]types.Transactions)
	for i, step := range steps {
		// Falling tips keep the steps in order.
		tip := big.NewInt(int64(len(steps)-i) * params.GWei)
		feeCap := big.NewInt(100 * params.GWei)
		if step.to == nil {
			txs[i], err = types.SignNewPriorityTx(keys[i], priorityKey, signer, &types.PriorityTx{
				ChainID: chainConfig.ChainID, GasTipCap: tip, GasFeeCap: feeCap, Gas: 50_000, To: &recipient, Value: common.Big1,
			})
		} else {
			txs[i], err = types.SignNewTx(keys[i], signer, &types.DynamicFeeTx{
				ChainID: chainConfig.ChainID, GasTipCap: tip, GasFeeCap: feeCap, Gas: 100_000, To: step.to, Data: step.data,
			})
		}
		if err != nil {
			t.Fatal(err)
		}
		stepOf[txs[i].Hash()] = i
		pending[crypto.PubkeyToAddress(keys[i].PublicKey)] = types.Transactions{txs[i]}
	}

	header := &types.Header{
		ParentHash: genesis.Hash(),
		Number:     big.NewInt(1),
		GasLimit:   genesis.GasLimit(),
		Time:       genesis.Time() + 10,
		Coinbase:   coinbase,
		BaseFee:    misc.CalcBaseFee(chainConfig, genesis.Header()),
	}
	engine := ethash.NewFaker()
	if err := engine.Prepare(chain, header); err != nil {
		t.Fatal(err)
	}
	w := &worker{chain: chain, chainConfig: chainConfig}
	env, err := w.makeEnv(genesis, header, coinbase)
	if err != nil {
		t.Fatal(err)
	}
	defer env.discard()
	if err := w.commitTransactions(env, types.NewTransactionsByPriceAndNonce(signer, pending, header.BaseFee), nil); err != nil {
		t.Fatal(err)
	}

	var have, want []int
	for _, tx := range env.txs {
		have = append(have, stepOf[tx.Hash()])
	}
	for i, step := range steps {
		if step.want {
			want = append(want, i)
		}
	}
	if fmt.Sprint(have) != fmt.Sprint(want) {
		t.Fatalf("miner included steps %v, want %v", have, want)
	}

	// The validators accept the block.
	block, err := engine.FinalizeAndAssemble(chain, header, env.state, env.txs, nil, env.receipts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newChain().InsertChain(types.Blocks{block}); err != nil {
		t.Fatalf("validators reject the miner's block: %v", err)
	}
	// And they refuse each priority tx the miner left out, at the point it
	// was left out.
	for i, step := range steps {
		if step.want || step.to != nil {
			continue
		}
		var body types.Transactions
		for _, tx := range env.txs {
			if stepOf[tx.Hash()] < i {
				body = append(body, tx)
			}
		}
		body = append(body, txs[i])
		statedb, _ := chain.StateAt(genesis.Root())
		_, _, _, err := chain.Processor().Process(types.NewBlockWithHeader(header).WithBody(body, nil), statedb, vm.Config{})
		if err == nil || !strings.Contains(err.Error(), "not permitted for priority sending") {
			t.Errorf("step %d: block processing gave %v, want the priority tx refused", i, err)
		}
	}
}

// fillTransactions commits a block in up to three batches: priority, local and
// remote transactions. The priority transactors must be read at the start of
// the block and after each transaction to their contract, as block processing
// reads them, and not again at the start of each batch.
func TestFillTransactionsReadsPriorityListOncePerBlock(t *testing.T) {
	var (
		contract  = common.HexToAddress("0x9999999999999999999999999999999999999999")
		forwarder = common.HexToAddress("0x8888888888888888888888888888888888888888")
		coinbase  = common.HexToAddress("0x7777777777777777777777777777777777777777")
		recipient = common.HexToAddress("0x6666666666666666666666666666666666666666")
	)
	chainConfig := new(params.ChainConfig)
	*chainConfig = *params.AllEthashProtocolChanges
	chainConfig.LondonBlock = big.NewInt(0)
	chainConfig.PriorityTransactorsContractAddress = contract
	signer := types.LatestSigner(chainConfig)

	// J is always listed. K is listed while slot 0 of the contract is set,
	// as it is at genesis.
	jKey, _ := crypto.GenerateKey()
	kKey, _ := crypto.GenerateKey()
	meta := func(key *ecdsa.PrivateKey) prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta {
		return prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta{
			PublicKey: hexutil.Encode(crypto.FromECDSAPub(&key.PublicKey)),
			Name:      "test",
		}
	}
	contractABI, err := abi.JSON(strings.NewReader(prioritytransactors.ETNPriorityTransactorsInterfaceMetaData.ABI))
	if err != nil {
		t.Fatal(err)
	}
	outputs := contractABI.Methods["getTransactors"].Outputs
	jOnly, err := outputs.Pack([]prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta{meta(jKey)})
	if err != nil {
		t.Fatal(err)
	}
	both, err := outputs.Pack([]prioritytransactors.ETNPriorityTransactorsInterfaceTransactorMeta{meta(jKey), meta(kKey)})
	if err != nil {
		t.Fatal(err)
	}

	word := func(v byte) []byte { return common.LeftPadBytes([]byte{v}, 32) }
	tx := func(key *ecdsa.PrivateKey, tip int64, to common.Address, data []byte) *types.Transaction {
		tx, err := types.SignNewTx(key, signer, &types.DynamicFeeTx{
			ChainID: chainConfig.ChainID, GasTipCap: big.NewInt(tip * params.GWei), GasFeeCap: big.NewInt(100 * params.GWei),
			Gas: 100_000, To: &to, Data: data,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	priorityTx := func(key, priorityKey *ecdsa.PrivateKey, to common.Address, data []byte) *types.Transaction {
		tx, err := types.SignNewPriorityTx(key, priorityKey, signer, &types.PriorityTx{
			ChainID: chainConfig.ChainID, GasTipCap: big.NewInt(2 * params.GWei), GasFeeCap: big.NewInt(100 * params.GWei),
			Gas: 100_000, To: &to, Value: common.Big1, Data: data,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	// newNode returns a mining worker with its own chain and pool, and a
	// second chain that checks the worker's blocks the way validators do.
	newNode := func(t *testing.T, prioritise bool, senders ...*ecdsa.PrivateKey) (*worker, *core.TxPool, *core.BlockChain) {
		alloc := core.GenesisAlloc{
			contract: {
				Code:    priorityListContract([2][]byte{jOnly, both}),
				Storage: map[common.Hash]common.Hash{{}: common.BigToHash(common.Big1)},
				Balance: big.NewInt(0),
			},
			forwarder: {Code: forwarderContract(contract), Balance: big.NewInt(0)},
		}
		for _, key := range senders {
			alloc[crypto.PubkeyToAddress(key.PublicKey)] = core.GenesisAccount{Balance: big.NewInt(params.Ether)}
		}
		gspec := &core.Genesis{Config: chainConfig, Alloc: alloc, GasLimit: 10_000_000}
		newChain := func() (*core.BlockChain, ethdb.Database) {
			db := rawdb.NewMemoryDatabase()
			gspec.MustCommit(db)
			chain, err := core.NewBlockChain(db, nil, chainConfig, ethash.NewFaker(), vm.Config{}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(chain.Stop)
			return chain, db
		}
		chain, db := newChain()
		validator, _ := newChain()
		poolConfig := core.DefaultTxPoolConfig
		poolConfig.Journal = ""
		pool := core.NewTxPool(poolConfig, chainConfig, chain)
		t.Cleanup(pool.Stop)
		w := &worker{
			config:      &Config{GasCeil: 10_000_000, PrioritiseElectroneum: prioritise},
			chainConfig: chainConfig,
			engine:      ethash.NewFaker(),
			chain:       chain,
			eth:         &testWorkerBackend{db: db, txPool: pool, chain: chain},
		}
		return w, pool, validator
	}
	mine := func(t *testing.T, w *worker, validator *core.BlockChain) *types.Block {
		t.Helper()
		parent := w.chain.CurrentBlock()
		env, err := w.prepareWork(&generateParams{timestamp: parent.Time() + 10, coinbase: coinbase, noUncle: true})
		if err != nil {
			t.Fatal(err)
		}
		defer env.discard()
		if err := w.fillTransactions(nil, env); err != nil {
			t.Fatal(err)
		}
		block, err := w.engine.FinalizeAndAssemble(w.chain, env.header, env.state, env.txs, nil, env.receipts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validator.InsertChain(types.Blocks{block}); err != nil {
			t.Fatalf("validators reject the miner's block %d: %v", block.NumberU64(), err)
		}
		if _, err := w.chain.InsertChain(types.Blocks{block}); err != nil {
			t.Fatal(err)
		}
		return block
	}
	included := func(block *types.Block, tx *types.Transaction) bool {
		return block.Transaction(tx.Hash()) != nil
	}

	// A local priority tx stays in the pool when its key is unlisted. If a
	// priority tx then lists the key again through another contract, it goes
	// in the priority batch and the local tx in the next one. Block processing
	// doesn't read the list again after that, so the local tx can't go in.
	t.Run("listed again through another contract", func(t *testing.T) {
		jSender, kSender, unlister := keyFor(t), keyFor(t), keyFor(t)
		w, pool, validator := newNode(t, true, jSender, kSender, unlister)

		kTx := priorityTx(kSender, kKey, recipient, nil)
		unlist := tx(unlister, 3, contract, word(0)) // outbids kTx
		if err := pool.AddLocal(kTx); err != nil {
			t.Fatal(err)
		}
		if err := pool.AddLocal(unlist); err != nil {
			t.Fatal(err)
		}
		block := mine(t, w, validator)
		if !included(block, unlist) || included(block, kTx) {
			t.Fatalf("block 1 should unlist K and leave its tx out, has %d txs", len(block.Transactions()))
		}
		for deadline := time.Now().Add(5 * time.Second); pool.Get(unlist.Hash()) != nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("pool didn't move on to block 1")
			}
		}
		if pool.Get(kTx.Hash()) == nil {
			t.Fatal("the pool no longer keeps a local priority tx whose key was unlisted; this test needs another way in")
		}
		relist := priorityTx(jSender, jKey, forwarder, word(1))
		if errs := pool.AddRemotesSync([]*types.Transaction{relist}); errs[0] != nil {
			t.Fatal(errs[0])
		}
		block = mine(t, w, validator)
		if !included(block, relist) {
			t.Fatal("block 2 is missing the tx that lists K again")
		}
		if included(block, kTx) {
			t.Fatal("block 2 has K's tx, but K isn't listed for block processing yet")
		}
	})

	// A local tx unlists K through another contract and K's priority tx is
	// remote, so it's in the next batch. Block processing still has K listed
	// at that point, so the miner can include it.
	t.Run("unlisted through another contract", func(t *testing.T) {
		kSender, unlister := keyFor(t), keyFor(t)
		w, pool, validator := newNode(t, false, kSender, unlister)

		unlist := tx(unlister, 3, forwarder, word(0))
		kTx := priorityTx(kSender, kKey, recipient, nil)
		if err := pool.AddLocal(unlist); err != nil {
			t.Fatal(err)
		}
		if errs := pool.AddRemotesSync([]*types.Transaction{kTx}); errs[0] != nil {
			t.Fatal(errs[0])
		}
		block := mine(t, w, validator)
		if !included(block, unlist) || !included(block, kTx) {
			t.Fatalf("block should have the unlisting tx and K's tx, has %d txs", len(block.Transactions()))
		}
	})
}

func keyFor(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}
