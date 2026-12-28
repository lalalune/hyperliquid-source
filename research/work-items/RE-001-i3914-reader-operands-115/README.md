# RE-001 #3914 · Record names and source locations in 90 L1 readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dd756259d00. Static ELF and compiler object comparisons.

## Which inputs changed?

The [five-component repair](../RE-001-node115-five-record-names/)
left its 90 L1 rows on the [waiting list](../RE-001-node115-five-record-names/waiting.tsv).
Their registered builds predated the name repair. That packet recovered
294 name references but retained 372 different panic locations in the
same functions. Its stored objects remain the control. The following
counts use only the L1 rows, selected by their window IDs and starts.

| Probe | Node functions | Corrected source locations |
| --- | ---: | ---: |
| global-votes | 75 | 297 |
| trading-state | 7 | 42 |
| p05-second | 5 | 30 |
| wave20 | 3 | 3 |

[build.py](build.py) stages these four harnesses with the earlier name
substitutions. It maps dependency paths to the three source directories
observed in the node under `/home/ubuntu/hl/code_Mainnet/z_vendor`.
These paths and names are fitted inputs. For rmp-serde and serde_core
the path change suffices. In the two JSON harnesses 24 references to
`read.rs` would still say 597:9 instead of 570:9. Following the
[map reader comparison](../RE-001-i3906-foundation-map-reader-operands/),
these two copies use the repository's vendored serde_json 1.0.152 in
place of 1.0.154. The index increment in that release is at 570:9.
This does not establish the original build's full dependency graph.

## Result

Two clean offline builds give the same [extracted records](comparison.json)
and [comparison log](replay.log). The 21 distinct Rust bodies cover
90 full FDEs, 265,800 bytes. All 246,928 bytes outside 4,718 four-byte
compiler displacements agree. The normalized CIE, personality, CFA,
LSDA, type entries, filters and 1,674 call sites agree. No frame address
or final link identity is inferred.

* All **1,683 data operands** agree under the
  [content checks](../RE-001-node115-five-operand-audit/node.py).
  They include 468 byte sequences, 1,098 objects and 117 table references.
  The 294 repaired names are RawSignatureTracker (255), UniqueKeyState (24),
  Range (6), ValidatorHardPolicy (6) and MultiSigTracker (3).
  The 372 corrected locations agree on path, length, line and column.
  The objects include 306 formatter pointers checked by the masked
  callee body fingerprint. Their internal relocations remain open.
* The table descriptors extend to the end of their input section.
  For example 0x17c1b80 uses 0x49d9a4, 0x49dd28, 0x49dd70 and 0x49dd84.
  These are four adjacent tables of 225, 18, 5 and 18 entries. Counting
  each suffix separately would repeat entries. [verify.py](verify.py)
  checks the load, sign extension, addition and jump pattern, the addends
  against the observed bases, and all **7,188** case offsets against
  instruction boundaries, counting each cell once per consumer.
* The 1,974 function, 941 GOT and 120 PLT references still use destinations
  read from the node. Called symbols are leads. Where equivalent reader
  bodies call different destructors the record retains the alternatives.
  This leaves 46 call sites with two alternatives. Matching the data
  does not attribute each identical copy to a unique Rust type.

The registry uses the already pinned
[placed bytes](../RE-001-node115-five-record-names/placed.bin).
The verifier joins the [prior comparison](../RE-001-node115-five-record-names/comparison.json)
to the new records by unlinked body SHA-256. It recomputes the placed
bytes, checking every field's offset, kind, addend and destination and
rejecting data differences. Rust symbol comparison removes trailing
legacy hash and LLVM number suffixes. No data content is masked.
The superseded rows are retained as `prior_candidate`. Window IDs,
owners, extents, compared bytes and gate status are unchanged.

## Replay

Run from the repository root with Rust 1.95.0, the locked Cargo cache
for wave20, Capstone, and the pinned node. No probe or capture runs.
The compiler objects are copied by the existing linker stand-in.

```sh
d=research/work-items/RE-001-i3914-reader-operands-115
out=$(mktemp -d work/readers.XXXXXXXX)
CARGO_BUILD_JOBS=3 python3 -B "$d/build.py" "$out"
python3 -B "$d/verify.py" --objects "$out" | cmp - "$d/replay.log"
python3 -B "$d/verify.py" | cmp - "$d/replay.log"
python3 tools/run_tests.py tests --only tests/test_l1_shared_reader_operands_115.py tests/test_five_record_names_115.py tests/test_agy_l1shared_relocation_fields_115.py tests/test_agy_l1shared_relocation_fields_w2_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The two relocation tests passed before replacement. Each then failed
its direct source-path assertion because a new reader superseded the
tested row. They now use the repository's existing ReplacedRows check
to verify every successor before making the same assertions on the
original row. The new tests exercise changed code, names, locations,
jump targets and frame instructions. They also compare both generations
of all 90 rows against the ELF.
