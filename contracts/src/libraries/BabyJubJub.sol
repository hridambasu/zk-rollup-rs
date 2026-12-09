// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BABYJUBJUB_D} from "../generated/RollupParams.sol";

/// @title BabyJubJub
/// @notice Validation of L2 public keys, which are BabyJubJub points in the
/// twisted Edwards form `x^2 + y^2 = 1 + d * x^2 * y^2` over the BN254 scalar field.
library BabyJubJub {
    /// @dev BN254 scalar field modulus (the curve's base field).
    uint256 internal constant R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @notice Whether `(x, y)` can own an L2 account.
    /// @dev Requires canonical coordinates, a point on the curve and `x != 0`.
    /// `x != 0` rules out the identity `(0, 1)` and the order-2 point `(0, -1)`,
    /// and lets the circuit use `pk.x == 0` as the "empty account" marker.
    /// Prime-order subgroup membership is not checked here (it would need a
    /// scalar multiplication); a key outside the subgroup can receive funds but
    /// can never sign, so it only harms the depositor who chose it.
    function isValidPublicKey(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 || x >= R || y >= R) return false;
        uint256 xx = mulmod(x, x, R);
        uint256 yy = mulmod(y, y, R);
        uint256 lhs = addmod(xx, yy, R);
        uint256 rhs = addmod(1, mulmod(BABYJUBJUB_D, mulmod(xx, yy, R), R), R);
        return lhs == rhs;
    }
}
