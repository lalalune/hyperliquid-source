# RE-012 #11358 · Clear an agent after a state-file start

Integrated `hl-node`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.

A zero agent address with a name previously refused the entire block.
The [entry comparison](../RE-010-i3919-approve-agent/README.md) and
[erase study](../RE-001-i3914-l1-shared-agent-erase-exec/README.md) put
that path before the volume-dependent write. A removal uses the agent
tracker and block time that the state-file path already has. A new
named grant still needs the owner's volume and sub-account volumes.
This patch keeps such grants, named clears inside multiSig, and
vault-routed actions outside state-file execution.

## Observations

[verify.py](verify.py) starts with the [clock fixture](../RE-012-i11358-state-file-clocks/clocks.rmp).
It adds synthetic keys, rows and, in one case, an account with its own
nonce history. Each distinct input must round-trip through the #115
reader and writer. The block-start clock and post-only steps use
[the earlier interpreter](../RE-012-i11358-state-file-clocks/clocks115.py).
On a new bucket, 0x54bad4e..0x54bad84 passes the tracker at +0x3af0,
a copy of the block time and the owner map at +0x968 through slot
0x64e7900. The probe interprets 0x3be8660 with these arguments.

Each action enters admission at 0x54848e0 with the signer result
and broadcaster supplied. The writer at 0x5480950 gives the complete
checkpoint after each step. The paths include 0x3be79a0 and exclude
0x3be7200, the chain lookup and both volume folds. No target process,
private key, signature generation or external connection is involved.

| Sequence | Blocks | Result |
| --- | ---: | --- |
| missing | 6 | A second request while pending returns 0x173. Missing names return 0x5c and allocate empty lists in arrival order. |
| before, due, after | 6 | A nanosecond before the six-second deadline the reverse key remains. At the deadline and one nanosecond later it is gone. |
| owners | 6 | Three owners enter the pending map in descending address order. Reverse and nonce removals move the last key into the freed slot. |
| account | 2 | The reverse entry disappears, while the key's own account retains its nonce ring. |
| primary | 3 | With only a deadline suffix the parsed name is absent. The primary owner is removed by swap removal. |
| names | 3 | A malformed deadline returns 0x57 and an expired one 0x58. A name with valid_forever clears a named key. |

[steps.tsv](steps.tsv) contains the sequence, initial file SHA-256,
millisecond offset from 1,704,164,645,678, remaining nanoseconds,
owner, name, observed result and complete output SHA-256. A dash
denotes an empty block. The [Rust tests](../../../src/hl-node/src/block_actions/tests/named_clear.rs)
rebuild the inputs independently and use the existing state-file test
node. Every step passes the ledger through encoding and decoding before
checking the projected file. The test helper accounts for the same
two staking round words as the earlier cancellation work.

## Why the order is stored

The ordinary ledger encodes agent maps sorted by address. A zero key
can insert an empty extra row, append a pending owner or remove a
primary row. Expiry changes the reverse map and sometimes the nonce
map. Replaying only the final values loses the order of surviving keys.
[agent_order.rs](../../../src/hl-node/src/state_start/agent_order.rs)
records insertions and the number of preceding insertions at each
removal. A repeated owner insertion moves the key to the end.
The file projection applies the changes to the original map order.
This also tracks interleaved primary changes so a later clear sees
the correct position.

Tag 3 of the **local start section** carries those ordering records.
Existing tags 0, 1 and 2 are unchanged. An older binary cannot read
a new tag-3 ledger. This does not change the node #115 state-file
format. The local history can grow with agent turnover between file
starts. It cannot recover information already lost by older ledgers.
The tests reject empty or duplicate owner records, truncated payloads,
decreasing removal positions and positions beyond the recorded inserts.

## Reproduce

Use the pinned image at `artifacts/node/115/hl-node`, the vendored
sources, Python 3.12 and Rust 1.95.0. [offline.log](offline.log)
includes the failures and the separate integration check.

```sh
p=research/work-items/RE-012-i11358-restored-agent-clear
python3 -B "$p/verify.py"
export CARGO_NET_OFFLINE=true
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- named_clear agent_order precise_clocks
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test state_file_start --test agents --test approve_non_expiring_agent
```

Only the selected begin-block steps and the tested transitions are
covered. The hourly sweep, all other periodic work, live synchronization,
whole-checkpoint equivalence for arbitrary blocks and independent binary
identity remain open. No ownership, registry or acceptance change.
