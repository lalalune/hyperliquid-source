# RE-001 #3906 · How do reference oracle changes become a SmallMap?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static study against 9e2cb512ddb1d43663ac7522a991e2f33c766831.
Only the complete ELF VA range [0x2da2310, 0x2da24c0) is registered.

## Observations

The .eh_frame record at 0x11a199c spans 432 bytes. [oracle.py](oracle.py)
checks four attributed calls from duplicate-key visitors to that start. It follows
the direct and buffered JSON paths to the SetReferenceOracleConfig variant
label and two five-element UnvalidatedReferenceOracleConfigChange labels.
The MessagePack dispatcher also reaches this constructor.

| Access | Visitor → call | Value path |
|---|---|---|
| [JSON map](../RE-001-node115-oracle-map-27c7dd0/) | 0x27c7dd0 → 0x27c7f4e | 0x1dbe040 → 0x1ecafc0 |
| [JSON sequence](../RE-001-node115-oracle-changes-27d74b0/) | 0x27d74b0 → 0x27d76bb | 0x1de0150 → 0x1ecafc0 |
| Buffered JSON | 0x27d1260 → 0x27d14a8 | 0x21f1440 → 0x2062270 |
| [Buffered MessagePack](../RE-001-foundation-oracle-rows-281e590/) | 0x281e590 → 0x281e7fb | 0x21ef360 → 0x2100f20 |

Five more callers share the builder and 0x277b800 vector cleanup.
The reader at 0x27dadb0 calls 0x2648d20 at 0x27daeca and constructs at
0x27dafae. The other four are 0x278e8f0, 0x2792d30, 0x2794d60 and
0x2818dd0. The log pins the reader, builder and cleanup edges for each.
No additional reader comparison or dispatch attribution is claimed.

The cap at 0x27d1286 is floor(1 MiB / 72). At 0x2da23ce the scan
advances 72 bytes. Equal lengths lead to bcmp through 0x64df9f8.
On duplicate, 0x2324950 advances 72 bytes and tests two capacities.
The first skips zero at 0x2324980. The second skips signed nonpositive
values at 0x2324992. This agrees with a String key and optional owned
text in the change. The threshold at 0x2da2433 selects a deque for
at most 64 rows and a tree above 64. The tuple model is inferred from
the call paths, names and cleanup. No claim about all vote types.

## Rust comparison

[src/change.rs](src/change.rs) uses the RE-008 change type and the
[SmallMap constructor](../RE-001-node115-text-builders-2dacee0/build.sh)
with adjacent array windows. [build.sh](build.sh) adds this instantiation
to the compact and User constructors and uses four local ThinLTO units.
The earlier visitor builds gave 420 and 622 bytes. The isolated
constructor at four units gave 456. The combined build reproduces the
complete range twice, 387/432 raw and 384/384 outside twelve four-byte
PLT32 or GOTPCREL fields with addend -4. Zero raw-identical bodies.
The comparator validates destinations, bcmp import, allocator and sort
pointers, unwind PLT, CIE/personality, CFI and 44 LSDA bytes.
Both one-byte shifts, each of 432 bit flips with destination checks,
and changing JLE to JE in cleanup fail. Only this start passes masking
among the two 432-byte FDEs starting in [0x2d90000, 0x2dc0000).

| Callee | Four units | Matching build | Raw equal |
|---|---:|---|---:|
| 0x24d1e70 deque shrink | 362 | Local and link | 336/362 |
| 0x26d2f10 insertion sort | 376 | Local and link | 368/376 |
| 0x2324950 element drop | 89 | Six units | 80/84 |
| 0x23ba370 tree collect | 2779 | Link | 345/379 |
| 0x36fa7d0 stable sort via 0x64e82d0 | 336 | Link | 251/278 |
| 0x2deab40 vector cleanup | 149 | Six units | 136/144 |
| 0x2dee1c0 deque cleanup | 94 | Local and link | 78/94 |

The link retains the constructors from a ten-unit rlib with a four-unit
ThinLTO binary. The six-unit build omits the User constructors. The
two copies of vector cleanup in that profile have the same demangled
name and bytes. All seven helper bodies match outside their own fields
in the listed profiles. They receive no additional credit. The same link also reproduces
the collector's vector conversion (0x22c3550) and bulk tree build
(0x1d209d0), the builder's inner sort (0x3e36af0) and scratch cleanup
(0x36d5750), and the deque drop loop (0x24fccd0).

The collector sorts through 0x64e59e0 → 0x36fb850. The builder sort
passes masking there, but the call field at +192 leads to 0x3e6f080
instead of 0x3e36af0. The actual collector sort symbol resolves into
the alt_state_decode object and gives 320 versus 278 bytes. Its parent
collector also calls 0x2431a80 on unwind (149 versus 144). Neither
receives credit. Deeper callees, full data, vtables and final placement
remain open. No single linked graph or identity gate claim. Next isolate
the upstream sort at 0x36fb850 and its comparator at 0x3e6f080.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python,
pyelftools, capstone and binutils. Cargo uses the locked offline spot
harness for the state type and allocator. Two fresh dependency builds
from the order comparison were reused for this run. The check assembles
two new builds by default. Neither captured nor compiled probes run.

```sh
p=research/work-items/RE-001-node115-oracle-builder-2da2310
bash "$p/check.sh" >work/oracle-replay.log
cmp "$p/offline.log" work/oracle-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x2da2310 --stop-address=0x2da24c0 artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x2324950 --stop-address=0x23249a4 artifacts/node/115/hl-node
```

[offline.log](offline.log) retains the comparisons. To regenerate
[bodies.bin](bodies.bin) and [census.json](census.json), use
`python3 "$p/oracle.py" BUILD_DIR --write` with one build directory.
Register via `python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
then run `make catalogue` and `python3 tools/byte_window_overlaps.py`.
