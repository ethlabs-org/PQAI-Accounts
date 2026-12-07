// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "../LeanSphincsFrameAccount.sol";

/**
 * @title LeanSphincsFrameAccountOpt
 * @notice Gas-optimized EIP-8141 + ERC-4337 leanSPHINCS smart account paired with
 *         `FrameOpsOpt` (op 4: fused `FIND_CLAIM_AND_APPROVE`) and `LeanSphincsProofVerifierOpt`.
 *
 *  VERIFY-frame optimizations over `LeanSphincsFrameAccount`:
 *    1. Single `DELEGATECALL` to `FrameOpsOpt` op 4 (`FIND_CLAIM_AND_APPROVE`) instead of two
 *       separate `DELEGATECALL`s (`FIND_CLAIM` + `APPROVE`), eliminating one warm `DELEGATECALL`,
 *       one duplicate `TXPARAM(0x0a)`, and one helper dispatch round-trip.
 *    2. Zero-allocation scratch-memory call framing (`0x00..0x7f`) instead of Solidity `abi.encode`
 *       + `abi.decode` + dynamic `bytes memory` return copy.
 *    3. Exact error parity: bubbles `InvalidProof()` (`0x09bde339`) on missing/untrusted claim and
 *       reverts `FrameOpFailed()` (`0x83ff7d4e`) on empty helper revert; preserves all ERC-4337,
 *       UUPS, owner-key rotation, `AddressLikeKey`, and plain-ETH `receive()` semantics identically.
 */
contract LeanSphincsFrameAccountOpt is LeanSphincsFrameAccount {
    constructor(IEntryPoint anEntryPoint, address aFrameVerifyHelper, address aProofVerifier)
        LeanSphincsFrameAccount(anEntryPoint, aFrameVerifyHelper, aProofVerifier)
    {}

    /// @dev Fused EIP-8141 VERIFY frame using `FrameOpsOpt` op 4 (`FIND_CLAIM_AND_APPROVE`).
    function _verifyFrame() internal virtual override {
        address helper = frameVerifyHelper;
        address verifier = proofVerifier;
        bytes32 key = owner();
        assembly {
            // _verifyFrame unconditionally exits via return(0, 0) or revert(...), so 0x00..0x7f
            // is dead scratch memory requiring only 1 word of expansion beyond FMP initialization.
            mstore(0x00, 4) // FrameOpsOpt op 4: FIND_CLAIM_AND_APPROVE
            mstore(0x20, verifier)
            mstore(0x40, key)
            mstore(0x60, 7804) // FrameOps.LEANSPHINCS_DATA_LENGTH (64 + 7740)
            let ok := delegatecall(gas(), helper, 0x00, 0x80, 0x00, 0x00)
            if iszero(ok) {
                let sz := returndatasize()
                if iszero(sz) {
                    // FrameOps.FrameOpFailed() selector = 0x83ff7d4e
                    mstore(0x00, shl(224, 0x83ff7d4e))
                    revert(0x00, 4)
                }
                returndatacopy(0x00, 0x00, sz)
                revert(0x00, sz)
            }
            return(0x00, 0x00)
        }
    }
}
