// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable7201} from "governance/Initializable7201.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";

/// @title PpoiListRegistry — the list commitments a PPOI check reads
/// @notice A PPOI list is a dataset of flagged (bad-actor) addresses, committed
///         as a sha256 balanced Merkle root. A list is updated by a **provider
///         signature** over `(listKey, root, epoch, chainId)` (EIP-712) —
///         `SignatureChecker`-uniform so a provider may be an EOA or a smart
///         account — or by the list's declared provider calling directly.
///
///         The registry carries `updatedAt` so a condition can fail closed on a
///         stale root: a list older than the condition's `maxAge` is not a pass.
///
///         Config (which providers may write which list, the authority) is
///         behind an `IGovernanceAuthority` seam: no owner in the core, and an
///         authorization-critical gate is never a bootstrap EOA.
contract PpoiListRegistry is Initializable7201 {
    /// @notice One committed list.
    struct ListState {
        bytes32 root;
        uint64 epoch;
        address provider;
        uint64 updatedAt;
        bool exists;
    }

    /// @dev ERC-7201 namespace: mythdao.ppoi.v1
    bytes32 private constant SLOT = 0x28b16008deca2c6158160f1cddb2a154e16ac832146c454abbd272a49b4ad900;

    struct Layout {
        mapping(bytes32 => ListState) lists;
        /// @notice who may write `listKey` (address(0) = anyone may, with a
        ///         signature over the update — the open-list rule).
        mapping(bytes32 => address) providerOf;
        /// @notice config gate: a governance authority (a GovernanceExecutor
        ///         via FutarchyStructure, or a Committee). address(0) = nobody.
        IGovernanceAuthority authority;
        /// @notice bootstrap owner: may configure only while authority == 0.
        address bootstrapOwner;
    }

    function _l() private pure returns (Layout storage l) {
        bytes32 s = SLOT;
        assembly ("memory-safe") {
            l.slot := s
        }
    }

    /// @notice EIP-712 domain.
    bytes32 public constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant UPDATE_TYPEHASH =
        keccak256("ListUpdate(bytes32 listKey,bytes32 root,uint64 epoch)");

    event ListUpdated(bytes32 indexed listKey, bytes32 root, uint64 epoch, address provider);
    event ProviderSet(bytes32 indexed listKey, address provider);
    event AuthoritySet(address indexed authority);

    error NotAuthorized(address caller);
    error InvalidProvider();
    error InvalidSignature();
    error ZeroRoot();
    error UnknownList(bytes32 listKey);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param authority_ the governance authority (never an EOA for a live gate)
    /// @param owner_ bootstrap owner; may configure only while authority == 0
    function initialize(IGovernanceAuthority authority_, address owner_) external onlyInit {
        Layout storage l = _l();
        l.authority = authority_;
        l.bootstrapOwner = owner_ == address(0) ? msg.sender : owner_;
        emit AuthoritySet(address(authority_));
    }

    function authority() external view returns (address) {
        return address(_l().authority);
    }

    function _onlyConfig() private view {
        Layout storage l = _l();
        address a = address(l.authority);
        if (a == address(0)) {
            if (msg.sender != l.bootstrapOwner) revert NotAuthorized(msg.sender);
        } else {
            if (!l.authority.isAuthorized(address(this), msg.sender, msg.sig, msg.data)) {
                revert NotAuthorized(msg.sender);
            }
        }
    }

    /// @notice Set the provider allowed to write `listKey` (config-gated).
    function setProvider(bytes32 listKey, address provider) external {
        _onlyConfig();
        _l().providerOf[listKey] = provider;
        emit ProviderSet(listKey, provider);
    }

    /// @notice Hand the config gate to a governance authority (owner only, once).
    function setAuthority(IGovernanceAuthority next) external {
        Layout storage l = _l();
        if (msg.sender != l.bootstrapOwner || address(l.authority) != address(0)) {
            revert NotAuthorized(msg.sender);
        }
        l.authority = next;
        emit AuthoritySet(address(next));
    }

    /// @notice The list state for `listKey`.
    function listOf(bytes32 listKey) external view returns (ListState memory) {
        return _l().lists[listKey];
    }

    /// @notice EIP-712 domain separator for this deployment.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("mythdao-ppoi-lists"), keccak256("1"), block.chainid, address(this))
        );
    }

    /// @notice The digest a provider signs for an update.
    function updateDigest(bytes32 listKey, bytes32 root, uint64 epoch) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked(bytes2(0x1901), domainSeparator(), keccak256(abi.encode(UPDATE_TYPEHASH, listKey, root, epoch)))
        );
    }

    /// @dev Signature-scheme-uniform verification: EOA (ecrecover) or ERC-1271
    ///      contract. Mirrors governance's AuthVote.isValidSignature without
    ///      importing OZ (the package stays dependency-light).
    function _isValidSignature(address signer, bytes32 hash, bytes memory signature) private view returns (bool) {
        if (signer.code.length == 0) {
            if (signature.length != 65) return false;
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly ("memory-safe") {
                r := mload(add(signature, 0x20))
                s := mload(add(signature, 0x40))
                v := byte(0, mload(add(signature, 0x60)))
            }
            if (v < 27) v += 27;
            address recovered = ecrecover(hash, v, r, s);
            return recovered != address(0) && recovered == signer;
        }
        (bool ok, bytes memory ret) =
            signer.staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", hash, signature));
        return ok && ret.length >= 32 && bytes4(ret) == bytes4(0x1626ba7e);
    }

    /// @notice Publish a list root. Either the declared provider calls, or any
    ///         caller presents a signature by the declared provider.
    function publish(bytes32 listKey, bytes32 root, uint64 epoch, bytes calldata sig) external {
        if (root == bytes32(0)) revert ZeroRoot();
        address provider = _l().providerOf[listKey];
        bool ok;
        if (sig.length == 0) {
            // an open list (no declared provider) may be published by its
            // publisher directly; a declared provider must be the caller
            ok = provider == address(0) || msg.sender == provider;
        } else {
            // with no declared provider, the signer IS the provider (the open-list rule)
            address signer = provider == address(0) ? msg.sender : provider;
            ok = _isValidSignature(signer, updateDigest(listKey, root, epoch), sig);
        }
        if (!ok) revert InvalidSignature();
        _l().lists[listKey] = ListState({
            root: root,
            epoch: epoch,
            provider: provider == address(0) ? msg.sender : provider,
            updatedAt: uint64(block.timestamp),
            exists: true
        });
        emit ListUpdated(listKey, root, epoch, msg.sender);
    }
}
