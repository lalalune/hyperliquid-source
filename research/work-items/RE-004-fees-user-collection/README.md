# RE-004 #3913 · How does FeeTracker read the collection of user states?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Fees, base 9cc2f31206. Static analysis only. All intervals exclude the end.

## Findings

The MessagePack sequence call at 0x1a4ffa9 passes control to 0x2b4c770.
It caps the size hint at 0x1084, calls the [pair reader](../RE-004-fees-user-pair/)
at 0x2b4c8d4, hashes the key and reaches 0x26f4ab0 at 0x2b4ca40.
The JSON sequence call at 0x1e36735 reaches 0x2b5a2f0. It obtains
the next pair at 0x2b5a39b and uses the same insertion routine at
0x2b5a460. The JSON pair calls the record reader at 0x1de5703.
Its duplicate-field paths reference F, T, l, m and r, the same set
as the [MessagePack record](../RE-004-fees-user-record/).

Both visitors materialize the overlapping immediates for “duplicate key”
and call 0x2abf0b0 twice. The model explains this as an insertion-ordered
map accepting a sequence of pairs and rejecting any replacement. The
returned optional prior value needs cleanup. The hint limit agrees with
floor(1 MiB / 248) for a pair. It bounds preallocation. The number
of entries can exceed the hint. Insertion uses a 256-byte bucket. These are inferred types
and field names. The code does not establish fee units or live state.

## Compiled comparisons

| FDE interval | FDE record | Raw equal | PC32 | PLT32 | GOTPCREL | GOTTPOFF | LSDA |
|---|---|---:|---:|---:|---:|---:|---|
| 0x2b4c770..0x2b4cced | 0x1183754 | 1265/1405 | 4 | 15 | 13 | 2 | 112 at 0x2671f8 |
| 0x2b5a2f0..0x2b5a6bd | 0x11848c4 | 855/973 | 4 | 13 | 10 | 2 | 100 at 0x26821c |
| 0x2abf0b0..0x2abf161 | 0x11799a4 | 149/177 | 0 | 4 | 3 | 0 | 32 at 0x25ba7c |
| 0x1de5450..0x1de58ad | 0x10bd434 | 993/1117 | 6 | 16 | 10 | 0 | 64 at 0x1cdf10 |
| 0x26f4ab0..0x26f4f1d | 0x1132408 | 1005/1133 | 11 | 6 | 15 | 0 | 76 at 0x230240 |
| 0x1ef6e90..0x1ef83b8 | 0x10c4c14 | 5030/5416 | 24 | 56 | 23 | 0 | 244 at 0x1dab34 |

Both post-LTO builds produce identical STT_FUNC bytes and placements.
The first two are fees visitors. The drop glue is rust-core and the last
three are library specializations. The six comparisons cover 9,297 raw
equal bytes and all 10,221 after placing 237 ELF relocations. No other
same-size indexed FDE has the same shape outside those fields. The scan
covers indexed starts with the same fixed 16-byte prefix.

The replay uses target-derived binding hypotheses. It applies S+A-P at
four-byte PC32, PLT32 and GOTPCREL fields, checks direct destinations,
GOT relocations, CFI, personality, unwind PLT and LSDA. Four RandomState
KEYS references use x86-64 initial-exec to local-exec TLS relaxation.
The checker reconstructs the register-preserving MOV or LEA and tests
the common observed TPOFF32 of -0x450 against the PT_TLS extent 0x1180.
The original TLS symbol identity is unproven. No other opcode changes.

The 90 entries at 0x5d1140 use two bases (+0 and +180). Each resolves
to a decoded instruction start. Expected vtables at 0x6420c38 and
0x6425a90 bind via RELATIVE to 0x26a13d0 and 0x292d390. The formatter
bodies place against “a tuple of size 2” and “struct UserState”.
The latter requires the explicit Serde expectation in build.sh.
The display adapter at 0x24a7c50 uses 0x64df720. Panic location suffixes
and columns agree. Prefixes differ and three source lines differ
(object to target 597 to 570 at 0x64229e8, 347 to 344 at 0x64378e0,
530 to 527 at 0x64378b0). Those data differences remain open.

## Reproduction and controls

From the repository root with the two harness lockfiles used by build.sh
and the pair packet's locked dependencies cached, run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-collection
bash research/work-items/RE-004-fees-user-pair/build.sh
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh combines the existing pair source and the repository's
[SeqMap implementation](../RE-001-node115-foundation-p07-seqmap-rmp-readers/harness/l/src/exch.rs)
with the locked indexmap build and trading encoder libraries. Model
tests cover empty and malformed records, ordering, adjacent and separated
duplicate keys, JSON, truncation and both sides of the hint boundary.
Without contextual lookups the two visitors measure 1389 and 893 bytes.
The alternative byte-sequence path called at 0x1a50308, 0x2b537f0,
has 281 differences outside relocation fields and possible TLS rewrites
despite equal 1469-byte extents. It is excluded.

census.py --write emits census.json and bodies.bin from compiled objects.
The default replay verifies the frozen outputs including indexed xrefs,
81,768 single-bit changes, 237 moved bindings, four corrupt TLS opcodes,
12 shifted extents, 25 data or unwind mutations and 32 dynamic mutations.
The two logs retain compact output. Additional callee comparisons are
diagnostic only. For example the same build gives 388 vs 363 for hashing
at 0x2b6e540 and 172 vs 162 for cleanup at 0x23136f0. Map destructors at
0x2474d20 and 0x2470760 still differ outside relocation fields. No extra
helper, vtable, data or unwind coverage is claimed. Complete transitive
helper identity, the byte-sequence path and whole-ELF identity remain open.
