import { AbiCoder, keccak256 } from "ethers";
import e2e from "./fixtures/e2e.json";

/** Fixture written by `zkr generate` (see crates/zkr-cli). */
export const fixture = e2e;

export const OpKind = { Noop: 0, Deposit: 1, Transfer: 2, Withdraw: 3 } as const;

export interface Op {
  kind: number;
  a: bigint;
  b: bigint;
  c: bigint;
  amount: bigint;
}

export const NOOP: Op = { kind: OpKind.Noop, a: 0n, b: 0n, c: 0n, amount: 0n };

/** BN254 base field modulus. */
export const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
/** BN254 scalar field modulus. */
export const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const BATCH_SIZE = 4;

/** Valid L2 public keys taken from the fixture. */
export const KEYS = Object.fromEntries(
  fixture.accounts.map((a) => [a.name, { x: BigInt(a.pubKeyX), y: BigInt(a.pubKeyY) }]),
) as Record<"alice" | "bob", { x: bigint; y: bigint }>;

export type FixtureBatch = (typeof fixture.batches)[number];

/** Exactly `BATCH_SIZE` operations, as `submitBatch` expects. */
export type BatchOps = [Op, Op, Op, Op];

function toBatch(ops: Op[]): BatchOps {
  if (ops.length !== BATCH_SIZE) throw new Error(`expected ${BATCH_SIZE} operations`);
  return ops as BatchOps;
}

export function batchOps(batch: FixtureBatch): BatchOps {
  return toBatch(
    batch.operations.map((op) => ({
      kind: op.kind,
      a: BigInt(op.a),
      b: BigInt(op.b),
      c: BigInt(op.c),
      amount: BigInt(op.amount),
    })),
  );
}

export function batchProof(batch: FixtureBatch): bigint[] {
  return batch.proof.map((word) => BigInt(word));
}

/** Pads a list of operations with no-ops up to the batch size. */
export function pad(ops: Op[]): BatchOps {
  return toBatch([...ops, ...Array(BATCH_SIZE - ops.length).fill(NOOP)]);
}

/** Public inputs as the contract assembles them. */
export function publicInputs(oldRoot: bigint, newRoot: bigint, ops: Op[]): bigint[] {
  return [oldRoot, newRoot, ...ops.flatMap((op) => [BigInt(op.kind), op.a, op.b, op.c, op.amount])];
}

export function hashInputs(inputs: bigint[]): string {
  return keccak256(AbiCoder.defaultAbiCoder().encode([`uint256[${inputs.length}]`], [inputs]));
}

export const DUMMY_PROOF: bigint[] = Array(8).fill(0n);
