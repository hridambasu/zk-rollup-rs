// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {NUM_PUBLIC_INPUTS} from "../generated/RollupParams.sol";

/// @title IBatchVerifier
/// @notice Verifier of zkr batch proofs.
interface IBatchVerifier {
    /// @notice Checks a Groth16 proof of the batch circuit.
    /// @param proof `[A.x, A.y, B.x_im, B.x_re, B.y_im, B.y_re, C.x, C.y]`.
    /// @param input `[oldRoot, newRoot, (kind, a, b, c, amount) x BATCH_SIZE]`.
    /// @return True iff the proof is valid for `input`.
    function verifyProof(
        uint256[8] calldata proof,
        uint256[NUM_PUBLIC_INPUTS] calldata input
    ) external view returns (bool);
}
