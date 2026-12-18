# RE-001 #3929 · Pretty JSON sequences of nested maps

Registration excludes 0x4616cb0, 0x50664e0. The existing
exact-copies-differing-callees shard already covers these bytes
on main at c6f0aa41fc. The independent probe results remain below
for comparison. This packet adds 3 windows.

Linux x86-64 node #115, ELF VA, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Compared against the empty-attribution rows of the s3 residual ledger.
Repository reference 405038e20e. Allocation is foundation, dependency
vendored-crates (serde_core 1.0.229, serde_json 1.0.154). Static only.

## Evidence

| Outer FDE, half-open | Direct call sites into it | Inner call | Inner row bytes | Raw agreement |
| --- | --- | --- | ---: | ---: |
| 0x45fc070..0x45fc8ae | 0x465a7f8, 0x466cc78 | 0x4618c50 | 16 | 2015/2110 |
| 0x45fc8b0..0x45fd0ee | 0x46646f8 | 0x4604d40 | 112 | 2016/2110 |
| 0x45ff6b0..0x45ffeee | 0x4665ae8 | 0x4605ea0 | 112 | 2016/2110 |
| 0x4616cb0..0x46174fe | 0x466d1a8 | 0x463dc00 | 48 | 2031/2126 |
| 0x50664e0..0x5066d2e | 0x5098378 | 0x5004020 | 48 | 2047/2126 |

The six callers are registered PrettyFormatter Compound::serialize_entry
instances, all calling at +0x108. See frames.txt for the e8 operands and
the compiled and target CFA programs. Each outer body writes a pair with
a 20-byte hex key. At +992 the second field selects a tree or a deque.
The deque offsets at +1130 onward scale indices by 16 (shift by four),
112 (imul by 0x70), or 48 (triple, then shift by four). Both paths pass
the new iterator on the stack to the inner collect_seq. The inner call
opcode is at +1235 or +1247. The two overflow Locations name serde_json
src/ser.rs at 1989 and 1979, column 9.

These observations and the Rust comparisons support nested L1Map iteration.
The layout witnesses do not identify business types or imply nonzero values
in the original schema. No first-party credit. The two 96-byte-row controls
0x45fb4e0 and 0x5039320 were already registered by the trading-state packet
and are excluded. No inner function is registered here.

## Implementation and comparison

The MIT probe adapts RE-002-node115-json-l1map-pair-seq (including its
impl-serde 0.4.0 hex implementation, ELF reader, cargo invocation and
operand checks) and the Iter/Entries split from
RE-002-node115-trading-state-encoders. The simpler enum iterator placed
four tree stores before the paths joined, differing at +1007. A wrapper
iterator with an out-of-line tree step reproduced the shared stores.
The non-inlined key writer models a separate u64 call for the 112-byte row.
Compact writers provide extra instantiations only.

Five distinct complete .text FDEs, three distinct outer object bodies,
10,125/10,582 raw bytes equal, zero raw-equal functions. All 10,102 bytes
outside 120 four-byte compiler relocation fields match. No instruction
rewrite or linked placement. census.json records every raw difference and
operand. bodies.bin includes helpers for checking and earns credit only for
the listed outer slices. The unwind comparator reports equality for all five
ranges, CFA programs and CIEs, with no LSDA. Pointers are compared by
referent. This does not establish whole-section layout.

Per outer body the 24 fields cover a memcpy slot, two panic slots, two
Locations, 16 reserve calls, tree next, hex serialization and the inner
collector. The tree binding checks registered destinations and node
offsets 580 and 582. Hex binds through existing windows. Reserve bodies
match outside their own fields. All five inner destinations are checked
against their existing compiled windows. Three also match local compiled
callees. For 0x4604d40 and 0x4605ea0 the local 1835-byte inner writer
has 14 unmasked differences in [768,785). The two groups of loads occur
in the opposite order. census.py checks the swapped groups exactly and
uses the independent RE-002-i3929-pair-store-json-seq comparison for
these callees. It never masks this difference in the local helper.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3, GNU c++filt,
rustc 1.95.0 and the locked Cargo cache. Use fresh build directories.
The release profile uses ThinLTO, opt-level 3, checked overflow, 16 codegen
units, save-temps and v0 symbol mangling. No target execution.

```sh
p=research/work-items/RE-001-node115-nested-map-pretty
export CARGO_BUILD_JOBS=4
python3 "$p/census.py" --build work/nested-first
python3 "$p/census.py" --build work/nested-second
python3 "$p/frames.py" work/nested-second | diff -u "$p/frames.txt" -
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first capture used --write with --build. builds.txt records two
builds. The verifier compares complete extents and rejects a changed entry
bit for every body. frames.py also requires a one-byte-short range to
fail. For registration run register.py --register followed by make catalogue.

No gate requested. The original key wrappers, deeper payload callees,
full relocation placement, data and vtable closure, and integrated build
remain open. Next trace the 112-byte row's payload call to identify its
104-byte value independently of the iterator layout.
