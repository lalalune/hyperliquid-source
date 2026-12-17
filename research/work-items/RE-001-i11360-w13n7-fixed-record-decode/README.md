# RE-001 / #11360 / #3929: fixed greeting record decoder composition

Worker 7; transport / serialization. Linux x86-64 hl-node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/coordinator snapshot IDs and tools are in `validation.json`. All new
implementation and evidence code is independently authored under MIT.
Only this new packet is changed; no progress or byte registry changes.

## Gap and prior evidence

The bounded question is whether the fixed greeting record's **complete decode
composition**, including each claim failure's cursor/counter state, agrees with
an independent Rust decoder. The newly tested sites include bulk counter
overflow at `0x58214bc/0x58214c3`, limit comparison at `0x58214d7`, and scalar
counter overflow at `0x582134e`. Focused prior replay/model search is retained
in `overlap-search.txt`; it found no hits outside this packet. This is not a
claim to discover these already disassembled instructions.

The prior `RE-005-node115-serialization-u8x2048-usize-pair-decode` matches the
record body with scalar/bulk helper calls. The prior
`RE-012-node115-stream-protocols/re009-3923-fixed-fields` tests reconstructed
Usize error classification. Neither supplies this composed target-interpreter
comparison with every payload truncation and near-u64-max initial counters.
The selected registry records are copied exactly into `registry-subset.json`;
no whole mutable registry is a replay dependency. These functions were already
registered: this packet claims new behavioral closure, not new function or
compiled-byte identity. The worker's previous sizing/writer packets are not
repeated or restored.

## Observations

Addresses are linked ELF virtual addresses, ends exclusive. Complete FDE
bounds/hashes, precise greeting call bytes, helper relocations and jump tables
are retained in `results.json`. `disassembly.txt` retains the full raw GNU
instruction exports for the five interpreted functions. No normalization.

| Complete FDE | Role |
| --- | --- |
| `0x5968840..0x5968980` | Record decoder |
| `0x5821340..0x5821425` | Usize claim and fast decode |
| `0x58214b0..0x582153d` | 2048-byte claim and bulk read |
| `0x5822710..0x582284c` | Short Usize reader |
| `0x5822700..0x582270e` | Integer-type error constructor |

The ownership chain checked from actual E8 bytes is greeting decode call
`0x5821dd9 → 0x582b520`, nested fixed-variant call
`0x582b576 → 0x4e05c10`, first boxed-record call
`0x4e05c56 → 0x5968840`. This binds the selected record to the greeting reply;
it does not interpret the enclosing dispatch or allocation. The known record
layout (two varints followed by 2048 bytes; native words at +0x800/+0x808) is
an input premise, not a new schema claim.

The new near-overflow observations, for compact words 0/1 and a complete body:

- Initial count `MAX-2064`, limit MAX: both words and bulk read succeed,
  consume 2050 wire bytes, and leave count MAX.
- Initial count `MAX-2063`: both words consume two bytes and charge 16.
  Bulk arithmetic overflow rejects before adding 2048; count remains
  `MAX-2047`, and the payload remains unread.
- Initial count `MAX-8`: first word charges eight and consumes one byte.
  The second word's arithmetic overflow preserves count MAX and that cursor.
- Initial count `MAX-7`: the first arithmetic overflow preserves the original
  counter and consumes nothing.

Arithmetic overflow therefore differs from exceeding a representable limit:
a nonoverflowing charge is stored even when it exceeds the limit. Limit
failure precedes input access; truncation after a successful charge keeps that
charge. Disabling the limit leaves the supplied count unchanged. The measured
bulk truncation reports the exact missing byte count and leaves the bulk
cursor untouched. The slow scalar path can consume its marker before failing;
the fast invalid-type path leaves it unread. Prior evidence established the
last distinction; here it is checked as part of the composition.

## Independent Rust and actual comparisons

`model.rs` implements complete semantic `Decoder::record`, `word` and `charge`
functions using only the standard library. Names are structural placeholders;
no application, key or signing meaning is assigned to the bytes. The model
is not a native ABI replica and uses no unlicensed inferred source.

`replay.py` builds this Rust with rustc 1.95.0, edition 2021,
overflow checks enabled, opt-level 0 and 3, in temporary packet-local paths.
It checks identical Rust results between profiles, then compares each result
against authenticated instructions interpreted by the existing MIT
`tools/x86_115.py`. No captured ELF is executed.

The 2,514 comparisons comprise every truncation of an 18-byte scalar pair plus
2048-byte body; every pair of nine scalar boundary values with/without a
suffix; finite/disabled limits with eleven initial counters; both scalar
positions with markers 251–255 and tail lengths 0–9; and noncanonical forms.
Successful comparisons check **all 2048 output bytes**, both words, consumed
length and charged counter. Errors compare active type/missing-count fields,
cursor and counter. Saved success rows use a byte digest for compactness;
comparison before recording uses the exact bytes.

Eight real-byte mutations change results: bulk charge, short-input threshold,
bulk overflow equality, scalar charge, scalar overflow equality, copy length,
first-word output offset and short-marker cursor increment. They bypass only
the image digest guard inside the explicitly labeled interpreter mutations.
Original ELF bytes never change. Initial harness failures and corrected operand
offsets remain in `first-run.log`, `second-run.log` and `validation.json`.

All scalar and bulk helpers on these paths are interpreted. The sole callback
models `memcpy`; the target slot `0x64df508` is checked as GLOB_DAT symbol 7.
RELATIVE slots `0x64e7f80` and `0x64e7f78` bind the actual short-reader and
error-constructor bodies. No allocator, panic or scheduling stub is used by
these selected paths. The interpreter remains a model of the CPU, not hardware
execution; helper big-endian mode is not reached by this little-endian caller.

## Replay and checks

From the repository root, no required arguments:

```sh
python3 -B research/work-items/RE-001-i11360-w13n7-fixed-record-decode/replay.py
(cd research/work-items/RE-001-i11360-w13n7-fixed-record-decode && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_serialization_u8x2048_usize_pair_decode_115 tests.test_serialization_box_record3_decode_115 -v
```

Replay authenticates the full target and exact three helper-source hashes in
`inputs.json`, then compares saved results. `--record` explicitly regenerates
only packet results. No Cargo graph, registry cache or historical Git object
is required. Raw passing output is in `replay.log`; seven focused regressions
pass in `regression.log`. `make doctor verify` passed before editing;
`make reproduce` passed (`reproduce.log`). A post-change `make verify` also
passed (`verify.log`). `make catalogue-check` failed because
`research/catalogue/byte-coverage.json` is stale (`catalogue.log`); its Git blob
is identical to baseline HEAD, recorded in `validation.json`. No shared file
was changed to resolve that pre-existing failure. The full unsharded test runner was
not run, as directed by the assignment.

A second replay passed in an isolated, different absolute root containing
spaces (`relocation.log`). It copied only model.rs, replay.py, results.json,
inputs.json, the three Python source helpers and the authenticated ELF as data.
The copy was temporary and removed afterward. Both optimization builds and
all corruption controls ran again there. This can be repeated by preserving
those paths beneath any new root; no other repository contents are required.

## Limits and next step

This is a bounded decoder composition result, not completion of #11360.
No new compiled-body comparison, numerical coverage credit, milestone change,
whole-FDE branch-coverage or whole-node equivalence is claimed. FDEs bound
exported context and are corroborated by decoded returns/calls; they do not
provide a whole-component denominator. Native Rust ABI identity, enclosing
boxed allocation, enclosing greeting decode error cleanup, framing and the
successful connection's first application request remain open. No captured
execution, networking, keys or signing occurred. Next compose the three-record
boxed decoder with these real helper paths, recording its allocation boundary
separately before claiming a complete nested greeting decoder.
