# RE-008 #3926 · How does the RPC store writer group its two counters?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bd360d658b. Static consensus caller study of a foundation JSON
row and a serde_json tuple element. All ranges use ELF VAs, ends exclusive.

## Evidence

The counters occupy **one nested array** after the title. The inferred JSON
shape, using placeholders for the timestamp and unsigned integers, is

```text
[time,["Rpc store size stats",[["tx_hash_to_tx",n],["block_hash_to_signed_block",m]]]]
```

The [clocked writer](../RE-008-node115-clocked-consensus-records/README.md)
established the 64-byte transfer. Its flat three-element payload also fits
that transfer. Two further observations distinguish the shapes.

* At 0x4fafc2a, 0x4fafc3f and 0x4fafc59 the producer selects the three
  strings with lengths 20, 13 and 26. It stores R15 and R12 after the
  respective counter labels and calls 0x4e3f320 at 0x4fafc80. The writer
  calls 0x50e3570 at 0x4e3f4a0 with the timestamped record at rsp+0x88.
* After the title and comma, 0x50e36c4 emits another opening bracket.
  The calls at 0x50e36e3 and 0x50e36f4 use the same compound and point
  to row offsets 32 and 56. Each 24-byte element supplies the label
  pointer, length and one word at +16. The element opens its own array,
  calls the escape routine at 0x5113ad8 and the unsigned decimal routine
  at 0x5113b18, then closes its array. The row closes three arrays and
  appends LF before 0x14c37f0. A flat build retains two element calls
  but produces a 951-byte row and fails the complete extent check.

## Implementation and comparison

[stats.rs](stats.rs) uses a distinct title type to let rustc inline the
outer string separately. The choice of newtype and usize, the time type
and the original compiler options remain inferences. The wrapper names
are local. The two builds use the same locked dependencies, then compile
the probe and link ThinLTO independently. [check.py](check.py) compares
whole STT_FUNC sections against complete .text FDEs and checks symbols,
instruction sites, branch destinations and unsigned LSDA call-site entries.
[offline.log](offline.log) records the original and compiler bytes for the
three unequal comparisons, fields, hashes and instructions counted.

| Function | Compiler / target bytes | Raw equal | Equal after placement |
| --- | ---: | ---: | ---: |
| Row 0x50e3570–0x50e39d9 | 1132 / 1129 | unequal extent | unequal extent |
| Pair 0x5113a50–0x5113c96 | 582 / 582 | 526 | 571 |
| Decimal 0x50fc010–0x50fc152 | 322 / 322 | 293 | 320 |

Only four-byte PC32, PLT32 and GOTPCREL fields with addend −4 are
placed, using endpoint minus field VA minus four. No other bytes are
masked. The row has 26 fields. Its instruction comparison relates the
target's direct spill of RDI to rsp+0x38 to a save through callee-saved
RBX and a spill after allocation success. The non-returning allocation
failure block moves. On failure the unfilled slot is never read. All
269 target instructions and 270 compiler instructions are accounted for
under these assumptions. Call cleanup destinations agree under this
mapping. The row's CFI advance, LSDA ranges and record placements differ.

For the pair, 519/530 fixed bytes agree outside 13 fields. At +0x1f the
compiler loads the vector pointer before the first-element test branches.
At +0x40 it reloads before writing state 2 on the comma path. The target
loads after the branch on the comma path and after the state store at
the join. For a valid non-aliasing serializer the state byte cannot
overlap the vector pointer. On the first path the compiler already has
that pointer and neither version emits a comma. The CIE and CFI agree
apart from placement, record links and zero padding. There is no LSDA.
For decimal the final unsigned check is `>= 21` versus `> 20` with the
same failure destination. The 200-byte decimal digit table agrees.

Eight previously compared helpers place all 1,366 bytes. These are
collect_str 0x4fcd860, the Display adapter 0x57a6f10, io::Error drop
0x50f0580, the four slots at 0x649ffd0 (drop, write_str, write_char and
write_fmt), and escape 0x50a3510. The Display adapter is a shared callee
outside this lane, checked only as a dependency. Location suffixes,
line and column agree, with differing build path prefixes. Timestamp
internals, allocator, reserve, panic and line-sink implementation closure,
indirect error drops and complete unwind sections remain open here.
The comparisons assume the helper ABI and valid Rust inputs. No runtime
or full-component equivalence claim, new byte credit or gate change.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12, Capstone 5.0.7, pyelftools 0.33 and cached Cargo inputs.
[build.sh](build.sh) adapts the MIT stream socket probe, reuses the
RE-012 tuple writer lock and RE-008 event row decimal adapter, and keeps
collect_str out of line on a temporary serde_json 1.0.154 copy.
It uses PIE, overflow checks, O3, one node codegen unit and ThinLTO.
All products stay under work/. No captured binary or probe is run.

```sh
p=research/work-items/RE-008-node115-rpc-store-counters
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/stats.rs"
bash "$p/build.sh" >work/rpc-counters.log
cmp "$p/offline.log" work/rpc-counters.log
```

The replay rejects a repeated second pair, object delimiter, wrong
helper, skipped state transition, incorrect state and altered decimal
bound. It also rejects both one-byte extent changes on each parent and
element. Next, isolate the optimization that moves the two vector loads
while preserving the reserve paths and decimal call.
