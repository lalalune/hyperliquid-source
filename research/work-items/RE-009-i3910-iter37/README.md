# RE-009 · #3910 · Archive cleanups, decode errors and snapshot request iteration

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input tree `a0f078a4c5e002326e0258e0bcdb8ca86e56c232` with the Storage
work and [maps36](../RE-009-i3910-maps36/). Static analysis only.

**698/698 raw code bytes with zero masks.** Five existing dependency records
previously matched 632 bytes with 22 remaining four-byte fields masked. This
comparison predicts all 30 fields in the original unlinked functions. It
preserves the previous IDs, labels, ownership and candidate chains. It adds
no code coverage, independent data registrations or component milestone.

| Function | Existing component and dependency | Raw before | Raw now | Predicted fields | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `0x24f9cd0` | foundation / rust-alloc | 114 | 126 | 5 | `0x111b954` | `0x2235a8` |
| `0x187f1b0` | foundation / rust-core | 56 | 66 | 4 | `0xcdaa70` | absent |
| `0x282a5e0` | foundation / rust-alloc | 164 | 172 | 6 | `0x114f2ac` | `0x23e074` |
| `0x18bdbb0` | action-wire / vendored-crates | 194 | 218 | 11 | `0x1094280` | `0x1aa65c` |
| `0x2327c00` | foundation / rust-alloc | 104 | 116 | 4 | `0x10f8650` | `0x210260` |

## What the Storage calls establish

[callers.py](callers.py) decodes complete caller FDEs and reconciles all 13
direct calls against [the Storage integration edge set](../RE-009-i3910-storage-integration/edges.tsv).
It compares each call with a compiler symbol from the typed reader, sequence
visitor or request visitor. The local argument instructions and release
calculations are retained in [comparison.json](comparison.json). The following
interpretations assume control reaches each call through the shown setup.

- **Precompile rows, `0x24f9cd0`.** The sequence visitor at `0x183e710`
  passes `rsp+0x10`. The archive reader at `0x1968f20` passes `rsp+0x610`
  and `rsp+0x1b0`. Each caller conditionally releases capacity times 56.
  The body reads capacity, base, head and length at offsets 0, 8, 16 and 24.
  It drops the occupied slices of a ring in logical order and drops the
  second slice on unwind. The typed reader identifies the small outer
  `ReadPrecompileCalls` representation, a deque of address and inner map
  pairs. The reader selects the archive row drop `0x18a49a0` twice. That
  drop and the independently reached map `0x1896930` agree on the same
  pair-slice helper `0x24af750` at all six sites. The earlier staking label
  is preserved as the original layout match.
- **Result cleanup, `0x187f1b0`.** The three reader landing pads call
  through `rsp+0x9a0`, `rsp+0x1150` and `rsp+0x1150`, then jump to
  `0x196bef1`. A leading dword other than 2 routes to `0x18a49a0`.
  Tag 2 selects the MessagePack error at +8. Inner tags 0 and 1 transfer
  the I/O word at +16 to `0x189e140`. Tags 5 and 6 release a string with
  nonzero capacity at +16 and pointer at +24. The other tags return.
  Five independent reader calls select the standalone error drop at
  `0x189f500`. That drop identifies the same I/O function. Each of the
  two seven-label PC32 tables has one solution among 1,948,048 aligned
  `.rodata` words. The contained and standalone tables begin at
  `0x4ad38c` and `0x4b058c` respectively. The scan tests the compiler's
  label offsets against disjoint data and checks actual instruction
  boundaries after revealing the functions.
- **Request visitor, `0x282a5e0`.** The `FileSnapshotRequest` L4 content
  visitor `0x1fba100` passes `rsp+0x10` at all three calls. The iterator
  stores allocation base, current pointer, capacity and end pointer at
  0, 8, 16 and 24. It drops remaining 32-byte serde `Content` values,
  including on unwind, and releases capacity times 32. The pair iterator
  `0x2823920` from the same visitor uses one private compiler symbol for
  both elements and cleanup. All three references select `0x2780900`
  among 32 candidates. Using the visitor's direct `Content` release at
  `0x21d8eb0` fails both fields. This path concerns a request decoder.
  No disk snapshot behavior follows from these calls.
- **Custom error, `0x18bdbb0`.** At `0x1969c19` and `0x196af4f`, seven
  contiguous 16-byte stores supply the by-value error at `rsp+0x1530`
  and `rsp+0x1b0`. Output areas are `rsp+0x9a8` and `rsp+0x618`. The first
  caller sets outer tag 2 and the second joins `0x196912f`. The function
  formats into a string, writes MessagePack syntax tag 6 with payload
  at +8 and drops the input. Formatter failure enters `unwrap_failed`.
  Unwinding releases any allocated string and drops the input. The
  [418-arm Display rebuild](../RE-010-i3912-error-display-match/) supplies
  the unique 14,879-byte peer `0x46ef710`. Of 13 matching 842-byte
  error drops, only `0x189d310` agrees on the I/O helper at all three
  calls. The two other 218-byte copies share Display but use different
  cleanup addresses.
- **Receipt vector, `0x2327c00`.** The reader passes `rsp+0x1b0` and
  `rsp+0x160`. The body reads pointer and length at +8 and +16 and
  advances 40 bytes on normal and exceptional paths. Each caller releases
  nonzero capacity times 8 times 5. The archive row and sequence visitor
  agree at four sites on the typed `ReceiptWire` destructor `0x2310540`,
  one of 23 compiler matches.

## Placement and controls

[export.py](export.py) collects pre-link compiler facts and excludes
previously resolved root operands from the predictions. The new Rust
probe emits the ring, Result, iterator and vector functions. The
[full reader](../RE-009-i3910-decode-full/) and
[archive decoders](../RE-009-i3910-archive-decoders/) supply typed
compiler checks. For the fifth function, the unlinked
[TWAP error constructor](../RE-005-i3912-twap-custom/) agrees with the
full reader on every local byte and RELA field. The frame for that body
comes from the reader object. [PINNED.sha256](PINNED.sha256) covers
the source extracts, compiler evidence, linked import sources and
shared replay code.

[verify.py](verify.py) authenticates the image and overwrites all five
bodies, their FDEs and associated LSDA bytes after parsing the ELF
headers. It removes all five entries from the frame index. Two independent
passes using `00` and `cc` must produce identical bytes and plans before
comparison against the unmodified image. [place.py](place.py) uses the
complete peer extents, comparing all bytes outside their compiler fields
and the available frame projections. [predictions.json](predictions.json)
records the candidates, 117 disjoint operand observations, switch
solutions and signed expressions `S + A - P`. GOT locations follow
unique relative slots. `_Unwind_Resume` follows the named JUMP_SLOT and
matching PLT stub. No code in `placed.bin` came from the captured image.

For the custom error's four data operands, seven reader calls first select
`fmt::Arguments` error conversion at `0x18be120`. The next 16-byte aligned
function matches a 213-byte sibling. The next two aligned functions
after the withheld body match 349- and 309-byte siblings. All three
independently agree on the string writer, panic literal, debug vtable,
`string.rs` location and unwrap slot. A fourth, 196-byte sibling agrees
on the same tuple. The replay checks unrelocated data, relative pointer
positions, function boundaries, path, line 2916 and column 14. Shared
compiler grouping and the layout choices are inferences. This does
not recover the source module partition or prove the bodies of every
vtable method.

[frames.py](frames.py) links the two compiler CIE shapes using the
unique Rust personality slot where present. The nearest lower and higher
functions sharing each CIE bracket one exact FDE-sized gap. Partitioning
the adjacent LSDA gap into four-byte aligned compiler records predicts
four entire FDEs uniquely. **The receipt LSDA position remains ambiguous.**
Three identical tables fit at `0x210248`, `0x210260` and `0x210278`.
After comparison the FDE selects the middle copy. The evidence retains
all three predictions. All five normalized frames, including CFA padding,
and all four LSDA byte strings match. No unwind or data windows are
proposed here.

The replay rejects 146 alternative links, 35 isolated code mutations,
14 switch mutations and three compiler alternatives. The first trial
used a `Vec<u8>` ownership substitute together with different retained
helpers. Its deque emits 451 bytes and its 66-byte Result passes an
address instead of loading the I/O word. A 116-byte vector of `Content`
advances 32 bytes. Two older same-size failures also remain checked.
They compare error tag 8 instead of 2 and use stride 72 instead of 40.
The prior placed deque called its three fields PC32 while the compiler
sections use PLT32. Both use addend −4 and the same offsets here.

The small probe uses a transparent item boundary, a layout-only
`Checked` enum and a reduced representation of `Bytes`. Its separate
slice, success and I/O bodies measure 308, 369 and 170 bytes. The
independent full peers measure 388, 696 and 206 bytes. The reader's
limited 35-byte Display also fails. The linked root results rely on
the independently typed full peers above. Original Rust names,
deeper implementations, whole-program linking and runtime behavior
remain outside this result.

## Replay

From the repository root, with the imported ELF, Python 3.12 and
Capstone 5.0.7, check the saved projection and evidence.

```sh
p=research/work-items/RE-009-i3910-iter37
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For fresh compiler units on Linux x86-64, use two empty output directories
and an installed rustc 1.95.0. The scripts retain post-ThinLTO objects
and pass `-C linker=true` to stop before a native link. The runs used
one CPU at nice 17 on existing Boat 08. The two source and unit hash
logs are [positive.log](positive.log) and [trial.log](trial.log).
The trial script derives the earlier source from the final probe.
[rebuild.log](rebuild.log) checks the exported objects and the separate
pre-registration proposal. [replay.log](replay.log) checks the saved
projection. No captured ELF or generated probe was executed.

```sh
p=research/work-items/RE-009-i3910-iter37
nice -n 17 bash "$p/build.sh" work/iter37-positive
nice -n 17 bash "$p/trial.sh" work/iter37-trial
python3 -B "$p/verify.py" --positive work/iter37-positive --trial work/iter37-trial
```

New probe and replay code is MIT. The Rust sysroot and existing
vendored serde, MessagePack and alloy declarations keep their upstream
licenses. The smoke build reads them from their pinned repository paths.
