# Cross chain key change propagation

Status of this document: a proposal for the interop standard discussion, built on
[ERC-8403](https://github.com/ethereum/ERCs/pull/2375). Numbers that are measured are
marked, everything else is open.

## The gap

One address on every chain means the address is a function of the initial key pair.
A rotation that runs on one chain changes nothing elsewhere:

- on a chain where the account exists, the old key keeps validating until the change arrives
- on a chain where the account does not exist, whoever holds the initial key pair can
  create the account first and control it, even after a rotate everywhere else
- the only general carrier for the change, a state proof inside the user transaction,
  makes every transaction big and expensive

```mermaid
flowchart LR
    U["rotate key\non L1"] --> L1["L1 account\nnew key"]
    U -.->|nothing travels| A["rollup, account deployed\nold key validates"]
    U -.->|nothing travels| B["rollup, no account\ninitial key can claim it first"]
    U -.->|nothing travels| C["chain without a bridge link\nproof would ride in the tx"]
    style U fill=#2a1114,color=#ff6b6b,stroke=#ff6b6b
    style A fill=#2a1114,color=#ff6b6b,stroke=#ff6b6b
    style B fill=#2a1114,color=#ff6b6b,stroke=#ff6b6b
    style C fill=#2a1114,color=#ff6b6b,stroke=#ff6b6b
```

## Proposal: empty mirrors, the home chain broadcasts

Three rules on top of the current design:

1. **homeChainId in the address recipe.** The factory preimage includes the home chain
   id. On the home chain the account starts with the initial keys as today. On every
   other chain the same address starts as an empty mirror: no keys, root zero. The
   initial key pair holds no authority anywhere except the home chain, so it can neither
   open the address nor claim it first.

2. **User transactions never carry a proof.** A mirror reads its own key slot, the same
   local read the design already uses for deployed accounts. The EIP-8141 public mempool
   rule and the STO-010 rule for ERC-4337 both admit it.

3. **The root travels on channels that already exist.** A singleton, ownerless
   broadcaster on the home chain reads the account's current root and sends it through
   each rollup's canonical L1 inbox: the deposit for OP stack chains, a retryable ticket
   for Arbitrum, a priority op for zkSync. A per stack adapter accepts records only from
   the aliased broadcaster, creates the mirror if it is not there, and applies the sync.
   Nothing is trusted beyond what the rollup already trusts for the same channel that
   carries assets. Chains without such a channel keep the permissionless sync of
   ERC-8403, where any party submits a storage proof and the mirror pays a capped reward
   from its own balance.

```mermaid
sequenceDiagram
    participant U as user
    participant L1 as home chain L1
    participant BR as broadcaster on L1
    participant IN as rollup L1 inbox
    participant M as mirror on rollup
    U->>L1: rotate key (one tx)
    L1->>BR: root readable
    BR->>IN: deposit / retryable / priority op with root
    IN->>M: delivered, sender aliased
    M->>M: mirror created empty, then sync applies the new root
    U->>M: later tx, reads its own slot only
    Note over M: old key never validates here
```

## Why this fits the direction of the standard

The objection to sync has been the proof in the transaction. Here the user transaction
is unchanged: same frames, same local read. The propagation work happens once per
rotation on the transport side, and the carrier is the rollup's own canonical message
path, not a per user relayer. The trust statement is exact: a chain believes a root
record only from the aliased broadcaster, and the broadcaster only reads the home chain.

This is the bridge attested adapter form added to ERC-8403 in
[ERCs#2375](https://github.com/ethereum/ERCs/pull/2375): an adapter MAY source home
state from a delivery channel, the channel authenticates the sender, and the record is
the proof format.

## Measured and open

Measured on the ERC-8403 demo contracts (commit `c963a68`, forge, 13/13 passing):
the sync call itself costs 22,184 min / 48,404 median / 82,604 max gas with a mock
adapter, excluding base cost and calldata.

Open, and this document does not claim them:

1. gas and latency of one broadcast per stack, L1 side and L2 execution
2. sender authentication of the zkSync priority op, aliasing unverified
3. the home chain on an L2 rather than on L1
4. non rollup EVM chains and non EVM forks need a light client adapter, trust is then
   explicit per mirror
5. chain specific implementations the group wants stay possible, but the module must not
   write the key slot, the slot stays writable by sync only, as ERC-8403 requires

## Links

- [ERC-8403, account authority lifecycle](https://github.com/ethereum/ERCs/pull/2375)
- [EIP-8141, frame transactions](../README.md)
- [PQAI Community Call #001, App and Wallet Impact](https://ethereum-magicians.org/t/30723)
