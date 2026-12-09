// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBatchVerifier} from "../interfaces/IBatchVerifier.sol";
import {NUM_PUBLIC_INPUTS} from "../generated/RollupParams.sol";

/// @notice Test verifier that accepts any proof, optionally only for one exact
/// set of public inputs. Lets contract logic be tested without generating proofs.
contract MockVerifier is IBatchVerifier {
    bool public accept = true;
    bytes32 public expectedInputHash;

    function setAccept(bool accept_) external {
        accept = accept_;
    }

    /// @notice Only accept proofs whose public inputs hash to `hash` (zero disables the check).
    function expectInputs(bytes32 hash) external {
        expectedInputHash = hash;
    }

    function verifyProof(
        uint256[8] calldata,
        uint256[NUM_PUBLIC_INPUTS] calldata input
    ) external view returns (bool) {
        if (!accept) return false;
        return expectedInputHash == bytes32(0) || keccak256(abi.encode(input)) == expectedInputHash;
    }
}
