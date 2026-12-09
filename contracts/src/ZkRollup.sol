// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

import {IBatchVerifier} from "./interfaces/IBatchVerifier.sol";
import {BabyJubJub} from "./libraries/BabyJubJub.sol";
import {
    BATCH_SIZE,
    GENESIS_STATE_ROOT,
    MAX_ACCOUNTS,
    NUM_PUBLIC_INPUTS,
    PUBLIC_INPUTS_PER_SLOT
} from "./generated/RollupParams.sol";

/// @title ZkRollup
/// @author Hridam Basu
/// @notice A zk-rollup for a single ERC-20 token.
///
/// Users deposit on L1 into an L2 account identified by a BabyJubJub public key.
/// Deposits are queued and must be consumed in order by batches. A batch is a
/// Groth16 proof that `stateRoot` transitions to a new root by applying
/// `BATCH_SIZE` operations (deposits, signed transfers, signed withdrawals and
/// no-ops), whose data is posted as calldata. Withdrawals become claimable on L1
/// as soon as their batch is accepted.
///
/// Anyone holding a valid proof may submit a batch: correctness comes from the
/// proof, not from the identity of the submitter.
contract ZkRollup is ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @notice Operation types; the numeric values are part of the circuit.
    enum OpKind {
        Noop,
        Deposit,
        Transfer,
        Withdraw
    }

    /// @notice Public data of one batch slot.
    /// @dev | kind     | a             | b            | c    | amount |
    ///      | Noop     | 0             | 0            | 0    | 0      |
    ///      | Deposit  | account index | pk.x         | pk.y | amount |
    ///      | Transfer | from index    | to index     | 0    | amount |
    ///      | Withdraw | from index    | L1 recipient | 0    | amount |
    struct Operation {
        OpKind kind;
        uint256 a;
        uint256 b;
        uint256 c;
        uint256 amount;
    }

    /// @notice A queued deposit.
    struct Deposit {
        uint256 pubKeyX;
        uint256 pubKeyY;
        uint32 accountIndex;
        uint128 amount;
    }

    /// @notice The bridged token.
    IERC20 public immutable token;
    /// @notice Verifier of batch proofs.
    IBatchVerifier public immutable verifier;

    /// @notice Current L2 state root.
    uint256 public stateRoot;
    /// @notice Number of batches accepted so far.
    uint256 public batchCount;
    /// @notice Number of L2 account indices assigned so far.
    uint256 public accountCount;
    /// @notice Number of queued deposits already consumed by batches.
    uint256 public processedDeposits;
    /// @notice Tokens owed to L2 accounts: deposited and not yet withdrawn.
    uint256 public totalValueLocked;
    /// @notice Tokens claimable on L1 per recipient.
    mapping(address recipient => uint256 amount) public pendingWithdrawals;

    Deposit[] private _deposits;
    mapping(bytes32 pubKeyHash => uint256 indexPlusOne) private _accountIndexPlusOne;

    /// @notice A public key was assigned an L2 account index.
    event AccountRegistered(uint32 indexed accountIndex, uint256 pubKeyX, uint256 pubKeyY);
    /// @notice A deposit was added to the queue.
    event DepositQueued(
        uint256 indexed depositId,
        uint32 indexed accountIndex,
        address indexed depositor,
        uint128 amount
    );
    /// @notice A batch proof was accepted.
    event BatchSubmitted(
        uint256 indexed batchId,
        uint256 oldStateRoot,
        uint256 newStateRoot,
        uint256 depositsProcessed
    );
    /// @notice A withdrawal in an accepted batch became claimable.
    event WithdrawalCredited(uint256 indexed batchId, address indexed recipient, uint256 amount);
    /// @notice Claimable tokens were paid out.
    event WithdrawalClaimed(address indexed recipient, uint256 amount);

    /// @notice The public key is not a valid BabyJubJub key.
    error InvalidPublicKey();
    /// @notice All `MAX_ACCOUNTS` account indices are taken.
    error AccountLimitReached();
    /// @notice The deposit would push the total in custody above 2^128 - 1.
    error DepositCapExceeded();
    /// @notice The token did not deliver the full amount (fee-on-transfer tokens are unsupported).
    error UnsupportedToken();
    /// @notice A batch consumes more deposits than are queued.
    error NoPendingDeposit(uint256 slot);
    /// @notice A batch deposit slot does not match the head of the queue.
    error DepositMismatch(uint256 slot);
    /// @notice The batch proof is invalid.
    error InvalidProof();
    /// @notice The recipient has nothing to claim.
    error NothingToClaim();

    /// @param token_ ERC-20 token bridged by this rollup.
    /// @param verifier_ Groth16 verifier of the batch circuit.
    constructor(IERC20 token_, IBatchVerifier verifier_) {
        token = token_;
        verifier = verifier_;
        stateRoot = GENESIS_STATE_ROOT;
    }

    // ---------------------------------------------------------------------
    // Deposits
    // ---------------------------------------------------------------------

    /// @notice Deposits `amount` tokens into the L2 account owned by `(pubKeyX, pubKeyY)`.
    /// @dev The first deposit for a key assigns it the next account index. A zero
    /// amount can be used to register a key without funding it.
    /// @return accountIndex The L2 account credited by this deposit.
    function deposit(
        uint256 pubKeyX,
        uint256 pubKeyY,
        uint128 amount
    ) external nonReentrant returns (uint32 accountIndex) {
        if (!BabyJubJub.isValidPublicKey(pubKeyX, pubKeyY)) revert InvalidPublicKey();

        // L2 balances are range-checked to 128 bits. Bounding the total in custody
        // bounds every balance, so a queued deposit can always be processed.
        uint256 newTotal = totalValueLocked + amount;
        if (newTotal > type(uint128).max) revert DepositCapExceeded();
        totalValueLocked = newTotal;

        accountIndex = _accountIndexFor(pubKeyX, pubKeyY);
        uint256 depositId = _deposits.length;
        _deposits.push(Deposit(pubKeyX, pubKeyY, accountIndex, amount));
        emit DepositQueued(depositId, accountIndex, msg.sender, amount);

        uint256 balanceBefore = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        if (token.balanceOf(address(this)) - balanceBefore != amount) revert UnsupportedToken();
    }

    // ---------------------------------------------------------------------
    // Batches
    // ---------------------------------------------------------------------

    /// @notice Applies a proven batch to the rollup state.
    /// @param newStateRoot State root after the batch.
    /// @param ops Public data of every slot; also serves as data availability.
    /// @param proof Groth16 proof (see {IBatchVerifier-verifyProof}).
    function submitBatch(
        uint256 newStateRoot,
        Operation[BATCH_SIZE] calldata ops,
        uint256[8] calldata proof
    ) external nonReentrant {
        uint256[NUM_PUBLIC_INPUTS] memory inputs;
        inputs[0] = stateRoot;
        inputs[1] = newStateRoot;

        // Deposits must be consumed in queue order and match it exactly.
        uint256 cursor = processedDeposits;
        for (uint256 i = 0; i < BATCH_SIZE; ++i) {
            Operation calldata op = ops[i];
            if (op.kind == OpKind.Deposit) {
                if (cursor >= _deposits.length) revert NoPendingDeposit(i);
                Deposit storage queued = _deposits[cursor++];
                if (
                    op.a != queued.accountIndex ||
                    op.b != queued.pubKeyX ||
                    op.c != queued.pubKeyY ||
                    op.amount != queued.amount
                ) revert DepositMismatch(i);
            }
            uint256 base = 2 + i * PUBLIC_INPUTS_PER_SLOT;
            inputs[base] = uint256(op.kind);
            inputs[base + 1] = op.a;
            inputs[base + 2] = op.b;
            inputs[base + 3] = op.c;
            inputs[base + 4] = op.amount;
        }

        if (!verifier.verifyProof(proof, inputs)) revert InvalidProof();

        uint256 batchId = batchCount++;
        uint256 oldStateRoot = stateRoot;
        uint256 depositsProcessed = cursor - processedDeposits;
        stateRoot = newStateRoot;
        processedDeposits = cursor;

        for (uint256 i = 0; i < BATCH_SIZE; ++i) {
            if (ops[i].kind != OpKind.Withdraw) continue;
            // The circuit range-checks `b` to 160 bits for withdrawals.
            address recipient = address(uint160(ops[i].b));
            uint256 amount = ops[i].amount;
            pendingWithdrawals[recipient] += amount;
            totalValueLocked -= amount;
            emit WithdrawalCredited(batchId, recipient, amount);
        }

        emit BatchSubmitted(batchId, oldStateRoot, newStateRoot, depositsProcessed);
    }

    // ---------------------------------------------------------------------
    // Withdrawals
    // ---------------------------------------------------------------------

    /// @notice Pays out everything claimable by `recipient`.
    /// @dev Callable by anyone: the tokens always go to `recipient`.
    /// @return amount Tokens transferred.
    function claimWithdrawal(address recipient) external nonReentrant returns (uint256 amount) {
        amount = pendingWithdrawals[recipient];
        if (amount == 0) revert NothingToClaim();
        pendingWithdrawals[recipient] = 0;
        emit WithdrawalClaimed(recipient, amount);
        token.safeTransfer(recipient, amount);
    }

    // ---------------------------------------------------------------------
    // Views
    // ---------------------------------------------------------------------

    /// @notice Total number of deposits ever queued.
    function depositCount() external view returns (uint256) {
        return _deposits.length;
    }

    /// @notice Number of queued deposits not yet consumed by a batch.
    function pendingDepositCount() external view returns (uint256) {
        return _deposits.length - processedDeposits;
    }

    /// @notice A queued deposit by id.
    function getDeposit(uint256 depositId) external view returns (Deposit memory) {
        return _deposits[depositId];
    }

    /// @notice The account index of a public key, if it has one.
    function accountIndexOf(
        uint256 pubKeyX,
        uint256 pubKeyY
    ) external view returns (bool registered, uint32 accountIndex) {
        uint256 stored = _accountIndexPlusOne[keccak256(abi.encode(pubKeyX, pubKeyY))];
        if (stored != 0) {
            registered = true;
            accountIndex = uint32(stored - 1);
        }
    }

    function _accountIndexFor(uint256 pubKeyX, uint256 pubKeyY) private returns (uint32) {
        bytes32 key = keccak256(abi.encode(pubKeyX, pubKeyY));
        uint256 stored = _accountIndexPlusOne[key];
        if (stored != 0) return uint32(stored - 1);

        uint256 index = accountCount;
        if (index >= MAX_ACCOUNTS) revert AccountLimitReached();
        accountCount = index + 1;
        _accountIndexPlusOne[key] = index + 1;
        emit AccountRegistered(uint32(index), pubKeyX, pubKeyY);
        return uint32(index);
    }
}
