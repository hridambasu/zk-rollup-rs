# zkr protocol specification

This document specifies the zkr rollup: the cryptographic primitives, the L2
state, the batch circuit and the rules enforced by the L1 contract. The Rust
state machine (`zkr-core`), the circuit (`zkr-circuits`) and the contract
(`ZkRollup.sol`) each implement the rules below; their tests check that they
agree.

## Notation and parameters

- `F` is the BN254 scalar field, `p = 21888242871839275222246405745257275088548364400416034343698204186575808495617`.
  All circuit values live in `F`.
- `TREE_DEPTH = 16`, `MAX_ACCOUNTS = 2^16`, `BATCH_SIZE = 4`.
- `BALANCE_BITS = 128`, `ADDRESS_BITS = 160`.

Parameters live in `zkr_core::params` and are exported to Solidity as
`contracts/src/generated/RollupParams.sol` by `zkr generate`.

## Hashing

`H_d(x_1, ..., x_n)` is a Poseidon sponge over `F` with width 3 (rate 2,
capacity 1), S-box `x^5`, 8 full rounds and 57 partial rounds. Round constants
and the MDS matrix come from the Grain LFSR of the Poseidon paper
(`find_poseidon_ark_and_mds(254, 2, 8, 57, 0)`).

The capacity element is initialised to a domain tag `d` instead of zero, which
separates the uses of the hash at no cost:

| Domain | Tag | Inputs |
| --- | --- | --- |
| Merkle node | 1 | `left, right` |
| Account leaf | 2 | `pk.x, pk.y, balance, nonce` |
| Transaction message | 3 | `kind, from, to, amount, nonce` |
| Signature challenge | 4 | `R.x, R.y, pk.x, pk.y, message` |

The output is the first rate element after absorbing all inputs and permuting.

## Keys and signatures

Keys are points on BabyJubJub in its `a = 1` twisted Edwards form
`x^2 + y^2 = 1 + d·x^2·y^2` over `F`, with `d = 168696/168700 mod p`
(`ark-ed-on-bn254`). `G` is the generator of the prime-order subgroup of order
`l`.

- Secret key `sk ∈ [1, l)`, public key `pk = sk·G`.
- Signing a message `m ∈ F`:
  1. `r = SHA-256("zkr/nonce" ‖ counter ‖ sk ‖ m) mod l` (deterministic, retried while zero),
  2. `R = r·G`,
  3. `e = H_4(R.x, R.y, pk.x, pk.y, m)`,
  4. `s = r + e·sk mod l`.
- Verification: `s·G == R + e·pk`, where `e` is interpreted as an integer.

Inside the circuit, `pk` and `R` are allocated with a subgroup check, so `e·pk`
equals `(e mod l)·pk` and the in-circuit check matches the native one.

## State

The state is a sparse Merkle tree of depth `TREE_DEPTH`. Leaf `i` holds

```text
leaf_i = H_2(pk.x, pk.y, balance, nonce)
```

for the account at index `i`. Unused slots hold the empty account
`(0, 0, 0, 0)`. Node hashing is `H_1(left, right)`; at level `k` the running
node is the right child iff bit `k` of the index is 1.

The root of the all-empty tree is the genesis root, `GENESIS_STATE_ROOT`.

**Invariant.** A slot with `pk.x = 0` is entirely empty. Only deposits set a
public key, and the L1 contract only accepts keys with `pk.x ≠ 0`; transfers
may only credit slots with `pk.x ≠ 0`. The circuit therefore uses `pk.x = 0` as
the "unregistered" marker.

## Operations

| kind | Name | Signed | Sender update | Recipient update |
| --- | --- | --- | --- | --- |
| 0 | no-op | no | identity | identity |
| 1 | deposit | no | identity | `balance += amount`, owner := `(b, c)` |
| 2 | transfer | yes | `balance -= amount`, `nonce += 1` | `balance += amount` |
| 3 | withdraw | yes | `balance -= amount`, `nonce += 1` | identity |

A signed operation authorises the message

```text
m = H_3(kind, from, to, amount, nonce)
```

where `to` is the recipient index for transfers and the L1 address (as a
160-bit integer) for withdrawals, and `nonce` is the sender's current nonce.

Every slot exposes five public inputs `(kind, a, b, c, amount)`:

| kind | `a` | `b` | `c` | `amount` |
| --- | --- | --- | --- | --- |
| no-op | 0 | 0 | 0 | 0 |
| deposit | account index | `pk.x` | `pk.y` | deposited amount |
| transfer | sender index | recipient index | 0 | amount |
| withdraw | sender index | L1 recipient | 0 | amount |

The batch public inputs are

```text
[old_root, new_root, kind_0, a_0, b_0, c_0, amount_0, ..., kind_3, a_3, b_3, c_3, amount_3]
```

for a total of `2 + 5·BATCH_SIZE = 22` field elements.

## Circuit

The batch circuit threads a running root `root_0 = old_root` through the slots
and finally enforces `root_4 = new_root`. For each slot, with private witnesses
for the sender and recipient accounts, their Merkle paths and the signature
`(R, s)`:

1. **Kind.** `is_noop`, `is_deposit`, `is_transfer`, `is_withdraw` are the
   indicator bits of `kind`, and exactly one of them is set.
   `is_signed = is_transfer ∨ is_withdraw`, `is_credit = is_deposit ∨ is_transfer`.
2. **Amount.** `amount < 2^128`.
3. **Sender opening.** The sender leaf hashes up its path to `root_in`. The
   sender index is the integer formed by the path bits.
4. **Signature.** With `m = H_3(kind, a, b, amount, sender.nonce)`: if
   `is_signed`, the subgroup-checked point `pk` equals `(sender.pk.x,
   sender.pk.y)` and `s·G == R + H_4(R, pk, m)·pk`.
5. **Sender update.** `sender.balance' = sender.balance - is_signed·amount`,
   range-checked to 128 bits (no underflow), and
   `sender.nonce' = sender.nonce + is_signed`. The updated leaf on the same
   path gives `root_mid`.
6. **Recipient opening.** The recipient leaf hashes up its path to `root_mid`.
7. **Ownership.** If `is_deposit`: `recipient.pk.x = 0` or
   `recipient.pk = (b, c)`. If `is_transfer`: `recipient.pk.x ≠ 0`.
8. **Recipient update.** `recipient.balance' = recipient.balance +
   is_credit·amount`, range-checked to 128 bits; if `is_deposit`, the owner
   becomes `(b, c)`. The updated leaf on the same path gives `root_out`.
9. **Public data binding.**
   - `a = is_deposit ? recipient_index : (is_signed ? sender_index : 0)`,
   - `b = recipient_index` if `is_transfer`; `b = 0` if `is_noop`;
     `b < 2^160` if `is_withdraw`,
   - `c = 0` unless `is_deposit`,
   - `amount = 0` if `is_noop`.

For a transfer with `from = to`, step 6 opens the sender's already-updated leaf,
so the balance is unchanged and only the nonce increases.

The circuit has 100,269 constraints for `BATCH_SIZE = 4`.

## L1 contract

`ZkRollup` stores `stateRoot` (initially `GENESIS_STATE_ROOT`), a deposit queue
and a cursor `processedDeposits` into it.

### Deposits

`deposit(pkX, pkY, amount)`:

- requires `0 < pkX < p`, `pkY < p` and `(pkX, pkY)` on the curve,
- requires `totalValueLocked + amount < 2^128`,
- assigns the next account index if the key is new (`accountIndexOf` returns it),
- appends `(pkX, pkY, index, amount)` to the queue and pulls exactly `amount`
  tokens (fee-on-transfer tokens revert).

Because every L2 balance is bounded by `totalValueLocked < 2^128`, a queued
deposit can never fail the circuit's range checks, so the queue cannot get
stuck. Because indices are assigned per key on L1, the ownership check of step 7
always holds for queued deposits.

### Batches

`submitBatch(newRoot, ops[4], proof)`:

1. Walks the slots; every deposit slot must equal the next queued deposit
   (`a`, `b`, `c`, `amount` against index, key and amount).
2. Builds the 22 public inputs from `stateRoot`, `newRoot` and `ops`.
3. Requires `verifier.verifyProof(proof, inputs)`.
4. Sets `stateRoot = newRoot`, advances the deposit cursor, and for every
   withdrawal slot credits `pendingWithdrawals[address(b)] += amount` and
   reduces `totalValueLocked`.

Anyone may submit a batch.

### Withdrawals

`claimWithdrawal(recipient)` transfers `pendingWithdrawals[recipient]` to
`recipient` and zeroes it. Anyone may call it.

### Verifier

`Groth16Verifier` is generated from the verifying key. It rejects proof
coordinates `≥ q` (the base field modulus) and public inputs `≥ p`, computes
`vk_x = IC_0 + Σ input_i·IC_{i+1}` with the `ecMul`/`ecAdd` precompiles and
checks

```text
e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) = 1
```

with the `ecPairing` precompile. Proofs are encoded as
`[A.x, A.y, B.x_im, B.x_re, B.y_im, B.y_re, C.x, C.y]`.

## Data availability and state reconstruction

`submitBatch` calldata contains every slot's public data, which is enough to
replay the state from genesis:

- deposit: set the owner of slot `a` to `(b, c)` and add `amount`,
- transfer: move `amount` from `a` to `b` and increment the nonce of `a`,
- withdraw: subtract `amount` from `a` and increment its nonce.

Signatures are not needed for reconstruction; they were checked by the proof.

## Trusted setup

Groth16 needs a circuit-specific setup. `zkr setup` performs a single-party
setup from OS randomness; `zkr setup --dev` and `zkr generate` use the public
seed `DEV_SETUP_SEED` so that the committed verifier and fixtures are
reproducible. Anyone who knows the seed can forge proofs for that verifier.
Production use requires a multi-party ceremony.
