# RE-009 #3923 · Does the text reader require a single complete AbciStateDe?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree e0a3a50611. Static analysis only. No gate change.

## Observations

The read_from_file instance at 0x26a3610 calls 0x1d74270 at 0x26a382e.
See [file reader](../RE-001-node115-foundation-boxed-file-reader/README.md)
and [loader](../RE-017-local-state-restore-115/README.md). The wrapper
covers [0x1d74270,0x1d743e0), FDE 0x10ae9e8. Its call at 0x1d742ba
reaches [0x1f3d760,0x1f3dfa3), FDE 0x10c6024. All are ELF VAs.

* On a clear low return bit, the wrapper tests the cursor against the
  length and scans trailing bytes using 0x100002600. Only HT, LF, CR and
  space advance the cursor. Any other byte leads to code 0x16, a call
  to 0x1d75420, disposal through 0x1d990c0 and a sized release of 0x27a8.
  The indirect release slot 0x64df4a0 points to 0x635de30.
* The visitor tests for '[' and '{'. On the map path the parsed key
  length must equal eight and its bytes must equal `exchange` (immediate
  0x65676e6168637865). The unknown-field path calls 0x1d75560, matched
  to IgnoredAny. Both the map at 0x1f3d9d6 and sequence at 0x1f3dad8
  call 0x1f2bd40. A leading dword of 2 selects the error path. The
  success paths copy 0x27a8 bytes to a heap allocation, with allocation
  failure edges at 0x1f3da14 and 0x1f3db23.
* [Inventory v2](../RE-009-node115-abci-inventory-v2/inventory.tsv)
  names the visitor by type and gives the wrapper only a caller lead.
  The reconstruction uses a derived one-field state containing a boxed
  layout witness. The inner field names and two-variant mode are synthetic.
  A skipped optional callback models potentially unwinding destruction.
  No private Exchange schema or destructor implementation is inferred.

## Comparison

`bodies.bin` concatenates the two complete rustc STT_FUNC bodies before
relocation. `census.json` records hashes, references, frames and controls.

| VA | Object / target bytes | Status |
| --- | ---: | --- |
| 0x1d74270 | 368 / 368 | 333 raw, 328/328 outside ten RELA fields, 368 placed |
| 0x1f3d760 | 2112 / 2115 | extent-mismatch, no aligned byte credit |

The wrapper masks only the four bytes of each object PLT32 or GOTPCREL
record. The replay checks instruction, symbol role, destination and addend
before placing S + A − P using the indicated target or slot. CFA program,
CIE and LSDA agree. Personality address binding remains open. Of 66
equal-length FDEs two qualify. The other at 0x3ef18b0 calls 0x404c260
and gets no entry here. The wrapper is tagged vendored-crates.

The visitor needs a different block order. The object places the map
allocation failure at +0x6ab after the field errors. The target places
it at +0x63e immediately after the sequence allocation failure. The jump
at source +0x6bb grows from two to five bytes. The replay pairs all 475
instructions, checks all 97 local jumps and fallthroughs, and checks the
other encodings after resolving 75 object fields to observed operands.
This is a structural comparison. No bytes are realigned for the registry.
The CFI programs match. The raw LSDAs differ, but all 34 protected ranges,
landing pads and actions agree under the same instruction mapping.

Nine helper bodies in offline.log already have windows. They match outside
their own relocation fields and receive no additional credit. Their
transitive calls, the formatter and panic data, vtables, allocator and
personality bindings remain open. Symbol roles do not prove callee identity.
In particular, the model's peek_error and Exchange child bodies remain
unmatched. The next question is which build context emits the map failure
block before the field errors while preserving the other edges.

## Replay

From the repository root on Linux x86-64 with Rust 1.95.0, Python,
pyelftools and Capstone as in offline.log, using the pinned state-json-readers
and l1-shared-hash-byte-matches Cargo locks. Only independently built
Rust tests execute. The scripts require no network.

```sh
p=research/work-items/RE-009-node115-abci-json-restore
bash "$p/run.sh" >work/restore-check.log
diff -u "$p/offline.log" work/restore-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_abci_state_read115 tests.test_abci_state_decode_thread_115 tests.test_abci_statede_bin_visit_115 tests.test_register_census_delta tests.test_foundation_boxed_file_reader_115
python3 -B tools/byte_window_overlaps.py
```

Two independent object builds must agree. On replay, compiler symbol hash
suffixes in the JSON use equality classes. Raw code must agree exactly.
The controls flip each of 328 unmasked bytes, redirect each of ten fields,
redirect the visitor's map failure to the sequence failure, and enlarge
the boxed payload by eight bytes. Rust tests at optimization levels 0 and
3 cover map and sequence success, unknown, duplicate, missing and invalid
fields, extra elements and every trailing ASCII byte. These test the
layout probe only. To regenerate from source, use `bash "$p/run.sh" --write`
and then `bash "$p/register.sh"` and `make catalogue`.
