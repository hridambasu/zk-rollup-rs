//receive oracle data in L2
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./Rollup.sol";

contract BridgeL2 {
    address public rollup;

    event TokensDepositedL2(address indexed user, uint256 amount);

    constructor(address _rollup) {
        rollup = _rollup;
    }

    function receiveDeposit(address user, uint256 amount) external {
        // In practice, this should only be called by a trusted oracle
        Rollup(rollup).processDeposit(user, amount);
        emit TokensDepositedL2(user, amount);
    }
}
