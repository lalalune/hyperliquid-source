# RE-007 #3920 · MainOrHip3 MessagePack readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
These are two DEX registry reader FDEs. ELF virtual addresses have
exclusive ends. No captured code or linked probe was executed.

| Node FDE | Compiled bytes | Raw equal | Equal outside RELA | Sequence visitor |
|---|---:|---:|---:|---|
| 0x1c31270..0x1c34292 | 12,322 | 11,647 | 11,622/11,622 | 0x1865570, 2,230 bytes |
| 0x4ae7bd0..0x4aeabf2 | 12,322 | 11,647 | 11,622/11,622 | 0x48398b0, 2,202 bytes |

The [saved object text](bodies.bin) is the complete unlinked Rust
`STT_FUNC` common to the two builds. [census.json](census.json) records
both comparisons, object fields, distinct bindings, switches, FDEs,
cleanup data and helper results. The [offline comparison](offline.log)
also establishes that the 24-unit image reproduces the
[8,281-byte JSON reader](../RE-007-i3920-main-hip3-single/) and its 40
first-level helpers. Only the two MessagePack readers are proposed as
new windows. No milestone or whole-node equivalence claim.

## What changed

The [earlier control-flow analysis](../RE-010-dex-hip3-dispatch/)
paired the paths across a different ordering of duplicate-field errors
and exception handlers. That build still had 1,893 and 1,892 different
bytes outside relocations. The 2,000 to 1 control here reproduces its
complete negative comparisons and different LSDA. Branch likelihood
affects block placement. A diagnostic modeled
the relative frequencies of the six duplicate-field paths, other
error paths and cleanup blocks, and suggested candidate ratios for
independent rustc builds. This is a compiler hypothesis. It does not establish
the original flags or a runtime branch distribution.

[build.py](build.py) uses the MIT
[batch 10 probe](../RE-007-node115-dex-registry-identity-batch-10/harness/)
and its existing allocator-api2 stand-in and type assumptions. The
harness tree is `57e91ce9b22f80b660fb485142bc06f693b09b9b`.
The temporary serde_core Box allocation helper, vendored reader
adaptations, JSON error and slice consumers, and allocator features
are those of the [single-reader experiment](../RE-007-i3920-main-hip3-single/build.py).
Their licenses stay with the inputs. The [compiler wrapper](compile.sh)
passes likely and unlikely weights 9,997 and 8 to serde_core only.
The generated duplicate-field checks retain their default weights.
This one ratio preserves the JSON result and also places the
MessagePack blocks in the captured order. The two direct builds select
16 and 24 codegen units for alt_state_decode to reproduce the
different visitor at offset +5,309. The 16-unit image gives an
8,272-byte JSON function. Only the 24-unit image is used for the
joint JSON comparison.

### The Option call at +9,371

The first full reader match produced a five-byte forwarding jump
where the node calls the 241-byte Option of Hip3StarState reader
directly. The [temporary rmp-serde change](build.py) preserves
the actual operation in that method. It takes any cached marker,
otherwise reads exactly one byte and converts it with
`Marker::from_u8`. The std implementation of
[RmpRead::read_u8](../../../src/node115-db/vendor/rmp-0.8.14/src/decode/mod.rs)
delegates to Read::read_exact on that same one-byte array.
The read_marker caller wraps failures in MarkerReadError. The Null branch and restoration
of the non-Null marker for nested Options remain in the
[vendor source](../../../src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs).
This is an equivalent source hypothesis for the borrowed-byte
reader. The change shortens the intermediate compiler representation
enough for the 70-instruction import budget.

The rebuilt calls now directly reach the matching functions for
0x22a3a80 and 0x4d42b50.
The 241-byte object body at either site has SHA-256
`9d73c60330808cc4ea1a4da6c7d3739e0e478a58ad0d094b7ce56b4c7ec5913d`.
Its +83 reference selects the short-read descriptor and its +158
call reaches the same 5,519-byte reader referenced by the parent,
0x193bac0 or 0x49545d0. Redirecting the linked call to a distinct
238-byte deserialize_option present in each probe escapes the
relocation mask and fails the destination check.

Two [alternative builds](controls.log) produce identical parent
object text. Keeping the unmodified Option method retains the
five-byte jump at 0x4d42b50. Forcing `inline(always)` on that
method and raising the import limit to 75 yields a direct Option
call, while three other helper extents and three helper bodies of
equal length diverge. [controls.py](controls.py) verifies both
outcomes on the 24-unit probe.

## Checks

[verify.py](verify.py) requires each entire node FDE and an exact
object and linked symbol extent. The LLD map disambiguates local
definitions. It reuses the [earlier binding records](../RE-010-dex-hip3-bindings/)
for target addresses and the single-reader checks for member
selection, native TLS, linking and unwind. The mask covers only the
175 emitted four-byte fields per reader, consisting of 70 PC32,
74 PLT32 and 31 GOTPCREL fields. The two readers differ at 131 base
choices. Applying the observed target bindings to each object in a
separate comparison buffer reconstructs all 12,322 bytes per reader.
This uses target-derived addresses. The probes have different link maps.

Each reader has 2,229 decoded instructions, including 151 direct
jumps, 74 direct calls, 30 calls through memory and two calls through
r13. The latter share a memcpy load across the 176-byte schema
allocation. All five switch bases and their 504 signed entries are
checked against object labels, the linked probe and the node. The
2,078 instruction pairs after following the direct jumps are now at
identical offsets with no branch inversion. CIE and CFI checks pass,
as do the complete 356-byte LSDAs, 57 regions and 29 landing pads per
reader. The two incoming #115 calls are checked at +268 from
0x17b9270 and 0x4790bd0. Those caller bodies are outside this result.

The verifier independently follows 108 code fields, 56 data fields,
six imports and five switch references per reader. It checks all
19 constants including indirect methods and source locations, and
45 reached helper bodies with their own complete frames and
applicable exception records. There is no extra forwarding jump.
Within the helper set the verifier checks 309 code references and
155 shared data references in each image. Each image has 210 code
and 133 data references leaving that set. Their transitive placement
and the whole program remain open. A helper body match does not
establish its full dependency graph.

Controls omit each field and mutate each linked displacement. The
latter survives masking and fails the destination check, as does
redirecting the sequence call to the sibling visitor. Other controls
cover corrupted fixed bytes, all landing pads, table entries and
incoming edges. The separate JSON packet and the earlier negative
evidence are unchanged.

## Reproduce

From the repository root on Linux x86-64 use Python 3.12 with
pyelftools 0.33 and Capstone 5.0.7, rustc 1.95.0 (59807616e,
LLVM 22.1.2), bundled LLD, GNU ar and the vendored batch-10 inputs.
First replay the saved records. Then build in fresh scratch paths
with locked offline Cargo. Both builds and the control use
opt-level 3, checked release overflow, ThinLTO, v0 symbols, saved
objects and an import instruction limit of 70.

~~~sh
p=research/work-items/RE-007-i3920-main-hip3-twins
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
d=$(mktemp -d work/hip3-twins.XXXXXXXX)
python3 -B "$p/build.py" "$d/low" --units 16
python3 -B "$p/build.py" "$d/high" --units 24
python3 -B "$p/build.py" "$d/control" --units 24 --control
python3 -B "$p/verify.py" --build "$d/low" "$d/high" "$d/control" > "$d/offline.log"
cmp "$p/offline.log" "$d/offline.log"
~~~

To reproduce the two rejected 24-unit builds in the same scratch directory

~~~sh
python3 -B "$p/build.py" "$d/forwarded" --units 24 --forwarded
python3 -B "$p/build.py" "$d/inline" --units 24 --inline-control
python3 -B "$p/controls.py" "$d/forwarded" "$d/inline" > "$d/controls.log"
cmp "$p/controls.log" "$d/controls.log"
~~~

The default checks the saved body and records against the node. The
build mode repeats the object and link checks, regenerates the report
in memory and compares it with both saved files. The recording run
used `--write` with a separate output directory. Only compiler-generated
object bytes enter the proposed registration.
