# RE-001 #3906 · Loading the IP overrides file at 0x2c7e4d0

Foundation constructor and node-runtime schema, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 1d7bf13cce. Can a single Rust constructor account for both
directions of the configuration file and the error retained on failure?
Only the two schema-specific serializers qualify for registration here.
Use node-runtime as in RE-001-node115-gossip-priority-keys. The two
node.rs callers pass their results to the node_gossip_priority_config
label path in that packet. The generic writer's storage attribution
does not identify its type parameter.

## Evidence

ELF VAs. FDE 0x118e320 covers [0x2c7e4d0,0x2c7e9cc). The calls at
0x2aec55f in 0x2aeaef0 and 0x2cb7b7f in 0x2cb6500 pass different
Location pointers in RDX. Both name node/src/node.rs line 303 column
96. At +0x29c the callee loads 0x644db68, base/src/file_mod_time_tracker.rs
line 119 column 17, before the call through 0x64e0b18. See also
RE-001-node115-loc-edge-2c7e76c and RE-001-node115-gossip-priority-keys.

The following interpretation uses the compiled symbols in offline.log.
The file test at +0x2d selects the missing path at +0x69. The byte at
input +24 controls whether to save the default. The call at +0xa6
reaches 0x26a4e10, with a nonzero result going to unwrap failure.
An existing file takes the path clone, metadata query at +0x156 and,
on success, the reader 0x26a3930 at +0x18a. Metadata and read errors
converge on the log path at +0x224. After reporting, the constructor
returns the cloned path, a default value, a 5.0 interval, no previous
sample, the original error and the epoch. The success path at +0x320
uses the file timestamp and clears the error.

The writer calls 0x2accb90 for MessagePack and 0x2acc860 for pretty
JSON. Each loads the byte at input +32 and twice compares the map
against an empty ring through 0x2e3a710 (registered L1Map equality).
MessagePack adds the byte to the inverted equality result at +0x47.
JSON tests their OR at +0x79. Both conditionally emit the fields
at 0x605648 and 0x60564f. The model omits a false enabled flag and an
empty ip_to_override_index. Ipv4Addr and usize follow the reload
probe and 16-byte row stride. Their nominal types and the treatment
of absent fields during decoding remain inferences.

## Implementation and comparison

build.sh uses scratch copies of the locked MIT reload probe
RE-012-node115-file-mod-time-tracker and the generic writer from
RE-009-node115-abci-state-writer-copies. It retains the writer out of
line and uses std::fs::write at its byte sink. serialize.rs adapts the
ring/tree iterator from RE-001-node115-nested-map-pretty. The tracker
declares modified between value and checks. The reload probe supplies
the is_file, expand and report call boundaries. Their behavior is open.

Both 16-unit builds produce the same unlinked constructor and helper bodies.
The constructor is **unmatched**. Of 1,276 bytes, 1,054 agree raw.
Outside the 44 four-byte PC32, PLT32 or GOTPCREL fields, 1,052 of
1,100 agree. Addends are -4 except +20 for the arguments cell at
0x64f01c0 plus 24. The log lists every operand and resolved GOT slot.
The 92 LSDA bytes agree. CIE comparison excludes the personality field
and checks its slot separately. FDE comparison excludes record length,
CIE delta, initial PC, LSDA pointer and any extra zero padding. Both
constructor FDEs span 84 bytes.

All 48 differences outside fields are in the fallback at +0x2cb
through +0x305. check.py evaluates the straight-line moves in
[+0x2ca,+0x30b) independently on both sides. Eight disjoint writes
agree in offset, width and value, including the error read from
RSP+112 and written to output +88. The interval precedes the map
header stores in the node and follows them in the probe. This result
assumes disjoint output and stack, valid memory and ordinary execution.
It does not equate transient register values or intermediate stores.
The verifier rejects both length changes, a shifted start, seven
code/data mutations and a changed displacement in each field.

| Callee | Bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x26a4e10 write_value | 740 | 678 | 672/672 |
| 0x26a3930 read_from_file | 896 | 809 | 800/800 |
| 0x2600610 LimitedDisplay | 120 | 100 | 100/100 |
| 0x2c9ef10 IpOverrides drop | 39 | 31 | 31/31 |

Callee comparisons use the same compilation. Nested destinations are
recorded, with no recursive identity claim.

## Two complete serializer comparisons

The same Rust source in two build profiles gives the following results.
The reviewed ranges are complete FDEs and complete unlinked Rust symbols.
Each profile was compiled twice. The selected bodies, masks, helper
hashes and bindings reproduce across both runs.

| FDE | ELF VA range | Units | Raw equal | Equal outside fields | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x117be68 | [0x2acc860,0x2accb8b) JSON | 16 | 725/811 | 723/723 | 22 |
| 0x117beb8 | [0x2accb90,0x2accedc) MessagePack | 12 | 774/844 | 772/772 | 18 |

The serializer masks use four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. census.json records every destination, the compiled
names, other helper matches and misses. Both LSDA tables agree for
52 bytes each. The MessagePack FDE has four extra trailing zero bytes
in the probe. The JSON overflow locations agree on src/ser.rs, lines
2022 and 2032, column 9. Full paths differ (79 versus 59 bytes here).
The checker rejects a shifted start, truncation, extension and one
bit change at every position. Redirecting the boolean field to the map
field or the MessagePack map length to array length passes masking
and fails the separate destination check.

An initial probe with a local is_default function gave 386/723 equal
outside fields for JSON and 814 bytes for MessagePack at 16 units.
Keeping that predicate in base::u, following the separate-module
finding in RE-006-node115-orderbook-twap-writers, recovers the JSON
branch layout and retains Marker::to_u8. The other profile misses are
in offline.log. At 16 units MessagePack is 831 bytes. At 12 units
JSON is 1,765 bytes. The original partition is unresolved.

The marker at 0x25eab50 agrees raw for 78 bytes. The two 713-byte
length writers each match outside fields. Map equality is 775 versus
399, the two JSON field helpers are 640 versus 291 and 678 versus
344, write_str is 1,270 versus 1,184 and collect_seq is 1,059 versus
1,937. No helper, twin or constructor credit. Vtables, nested codec
behavior, source locations, the full build and whole-ELF identity
remain open. No gate change. Next isolate the tree traversal in
the longer equality probe for 0x2e3a710.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.
Use fresh build directories. Offline locked release, ThinLTO, 12 or 16
harness codegen units, overflow checks, v0 symbols. No executable runs.

```sh
p=research/work-items/RE-001-foundation-ip-load-2c7e4d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
d=work/iter22
for n in 16 12; do
    for i in a b; do bash "$p/build.sh" "$d/out$n$i" "$n"; done
done
python3 -B "$p/check.py" "$d/out16a" "$d/out16b" "$d/out12a" "$d/out12b" >"$d/replay"
cmp "$p/offline.log" "$d/replay"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial generation appends --write to check.py and uses census.py --register.
