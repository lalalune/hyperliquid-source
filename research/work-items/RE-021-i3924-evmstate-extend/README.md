# RE-021 i3924: revm EvmState Extend::extend for one (Address, Account) entry (1 window, 860 B, upstream)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **foundation**, dependency **rust-std** (std-internal hashbrown `HashMap` code instantiated for
revm-state 41.0.0 `Account`, alloy-primitives `Address` and alloy `FbBuildHasher<20>`). Not first-party credit. Static analysis
only; the node binary was never run.

## Result

`crate/` (MIT) is the same probe as RE-020-i3924-evmstate-account-drops (RE-002 wave-7 manifest and lockfile, the
RE-002-revm-journal-writer probe files, one `inline(never)` EvmState::from_iter in the library), built with **4** codegen
units for the probe package instead of 8 (rustc 1.95.0, thin LTO, tikv-jemallocator 0.6.0). The node FDE equals the rebuilt
function outside its linker relocation fields (`offline.log`):

| node FDE | bytes | rebuilt function |
|---|---|---|
| `0x296de00` | 860 | hashbrown `HashMap<Address, Account, FbBuildHasher<20>>` as `Extend`, `extend` for an array of one entry |

Observations: the only caller of `0x296de00` is `0x23bb360` (EvmState::from_iter, registered by RE-020). The body reserves,
hashes the 20-byte address inline (FbHasher<20> over foldhash: the 8, 8 and 4-byte words folded with the per-hasher seed and the
global seed read through GOT `0x64dfa78`), probes the SSE2 groups and inserts or replaces the 0xa8-byte value. Inference from
scratch builds, not committed evidence: with 8 package units (RE-020) the rebuild keeps the 20-byte array Hash impl out of line;
with 4 units it is inlined as in #115, while from_iter itself is inlined into its caller. So the two packets use different unit
counts; neither count is a claim about the node own partitioning.

## Limits

- Relocation fields are masked; unproven destinations are listed in `offline.log`.
- The owners table names lead crate:keccak_asm by the callers-dependency rule; the code is std generic code and is tagged
  rust-std here.
- No component gate changes.

Reproduce: `python3 research/work-items/RE-021-i3924-evmstate-extend/verify.py --build` (rebuilds, about 4 minutes).
