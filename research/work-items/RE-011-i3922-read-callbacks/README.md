# RE-011 · #3922 · Height and gas price under the shared read lock

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. Base a4c19c4a7d. The [outer handlers](../RE-011-i3922-lock-scoped-rpc-handlers/README.md)
left their callbacks open. Can one independently compiled read path reproduce
the height projection and distinguish the two gas price projections?

## Evidence

- Change types: non-ui
- Proof of change: Three complete .eh_frame ranges, previously unregistered.
  The table uses link-time VAs and exclusive ends. This change adds the
  packet, three shard entries, evidence pins and generated coverage.
- Test results: [Offline Rust tests, comparator and negative controls](offline.log).
  Tests cover field offsets, a pending writer, time saturation, absence,
  clipping, both headers, and releasing the guard when fee addition panics.
- Runtime logs: [Compiler fields, raw differences, bindings and exception data](records.json).
  Only the Rust harness ran. The captured executable was inspected statically.

| Projection | FDE | Bytes | Raw equal | Fields | Non-relocation differences |
| --- | --- | ---: | ---: | ---: | ---: |
| Height | 0x2a3eb60..0x2a3f072 | 1298 | 1130 | 42 | 0 |
| Big block price | 0x2a4bed0..0x2a4c477 | 1447 | 1271 | 44 | 0 |
| Gas price | 0x2a53630..0x2a53bd7 | 1447 | 1271 | 44 | 0 |

## Observations

The two paths of eth_latestBlockNumber and eth_blockNumber converge on
the same read at 0x2a3eb60. The unlocked result is the word at +0x39d8
from the pointer loaded at lock+0xb00. The other four direct calls in the
records lead from eth_bigBlockGasPrice and eth_gasPrice to distinct bodies.
Both compare a dword to 1 and use a floor of 100,000,000 even on absence.

| Method | Presence | Fee | Limit | Used |
| --- | --- | --- | --- | --- |
| eth_bigBlockGasPrice | +0x3ef0 | +0x3ef8 | +0x4118 | +0x4120 |
| eth_gasPrice | +0x3b40 | +0x3b48 | +0x3d68 | +0x3d70 |

On presence, slot 0x64df860 resolves to the [next base fee helper](../RE-011-node115-fee-history-block-entries/README.md)
at 0x143e6d0. Its arguments are used, limit, fee, 8 and 2. Loading limit
before used in Rust reproduces both load sequences. Swapping the two
headers in the source preserves the sizes and fails at 16 unmasked bytes
in each body. Incrementing the returned height produces 1289 bytes.

## Reconstruction and comparison

The MIT probe adapts the timing and comparator from [permit selection](../RE-011-i3922-permit-selection/README.md)
and the [writer overlap model](../RE-012-node115-lock-profiles/README.md).
The lock word is at +0x6a8. The tracking origin's nanosecond sentinel
at +0x128 selects the untracked path. The tracked path samples +0x118
before releasing the guard, then conditionally reports the overlap through
0x64e7058. The generic FnOnce bound on inspect matters. A direct field
access in its place gave a 1279-byte height body with a different unwind
path. The integer comparison mask after the three-second threshold comes
from matching seven tags. Their business meanings remain open.

Each section in bodies.bin comes unmodified from its own Rust function.
The comparison excludes only four bytes per PC32, PLT32 or GOTPCREL
relocation, verifies zero object operands and checks the symbol and
destination map in both directions per FDE. REPORT and its state at +24
share one base with addends -4 and 20. Both once.rs Locations are checked
against the path in their respective object files. The verifier compares
five mergeable constants, both lazy static layouts, vtable data, the GOT
resolutions, the eight direct callers and all 168 LSDA bytes. There are no
jump tables. The controls also corrupt an opcode, remove a relocation,
split a binding, and change a constant, path and LSDA.

The guard, two headers, label and opaque spans model the observed ABI.
The precise types, atomic ordering, sampling implementation, reporting
effects, initializer and vtable function bodies, and linked placement are
unresolved. No helper, component identity or whole ELF credit is claimed.
The remaining lock callbacks and the receipt polls need separate comparisons.

## Replay

From the repository root with cached Rust 1.95.0 and pyelftools 0.33.
Cargo uses opt-level 3, ThinLTO, 16 codegen units, overflow checks and
save-temps in the verifier.

```sh
p=research/work-items/RE-011-i3922-read-callbacks
CARGO_TARGET_DIR=$PWD/work/bx/build3 cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
