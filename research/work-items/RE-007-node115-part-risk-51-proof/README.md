# RE-007 #3916 · UserState reader, deque search and unwind placement

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f7af0efa5b74dcab057d07570eaa72276c5af13e plus this packet and
`src/node115-risk-user-state-ntl/ring_checks.rs`. New work MIT. Static ELF
inspection only. All addresses are ELF virtual addresses.

## Evidence

- Change types: non-ui
- Proof of change: a single Rust object now reproduces the reader's call to
  the actual alloc search, its full leaf body and both unwind programs.
  The new placement candidates are 100 bytes of .eh_frame and 16 bytes of
  .eh_frame_hdr. No additional text coverage or gate credit requested.
- Test results: one Rust test, five existing pytest cases and six corruption
  controls passed. Replay stdout compared identical. make doctor passed.
  make verify exited 2 on the base and with this change at verify_packets,
  digest mismatch for ../../../tools/node115_lu_bintableinit_caller_6sites.py.
  The integration suite was outside this worker's scope.
- Runtime logs: [offline.log](offline.log) contains object hex, RELA fields,
  compact target disassembly, comparisons, Rust result and negative controls.

Run at repository root with work/ present. The verifier builds serially
with rustc +1.95.0, opt-level 3, overflow checks, edition 2021, one PIE
codegen unit for recon and the local opaque rlib. Only the Rust test runs.

```sh
p=research/work-items/RE-007-node115-part-risk-51-proof
python3 "$p/verify.py" >work/replay51
cmp "$p/offline.log" work/replay51
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_risk_user_state_ntl_115.py
rustfmt +1.95.0 --check src/node115-risk-user-state-ntl/ring_checks.rs
make doctor
make verify
```

## Observations

The [previous reader packet](../RE-007-node115-risk-user-state-ntl/README.md)
pins main.rs. Its position_ring_search has no relocations but emits 286
bytes against 284. The verifier preserves that negative build and changes
only the wrapper attribute from inline(never) to inline(always) in work/.
The reader stays identical to the original object. Its PLT32 at +0x133
now names VecDeque::binary_search_by, raw 284/284 at 0x455cb20. The
call at 0x3beb832 matches via S + A - P from the independently located
leaf. The unplaced reader matches 571/626, including 570/570 outside
14 four-byte RELA fields. The other 13 destinations are observations only.
No machine code is patched. The test exercises both sides of a wrapped
72-byte row search, insertion indices, a hit via position_of and a miss
before indexing empty oracle rows.

| PC range | FDE | Object raw | Placed | Header row |
| --- | --- | --- | --- | --- |
| 0x3beb700..0x3beb972 | 0xe4ef18 | 73/80 | 80/80 | 0xc2068c |
| 0x455cb20..0x455cc3c | 0xed1130 | 13/20 | 20/20 | 0xc41ebc |

For known sorted unwind indices 66440 and 83598 the previous PC extent
predicts each start with 16-byte alignment. The next start checks the
aligned compiled end. The preceding physical FDEs at 0xe4eef8 and
0xed10e4 predict the record addresses by length. These and the following
records point to the same 24-byte CIE at 0xca6ed8, identical to the
compiler CIE. The reader's preceding PC row uses a different CIE, so its
physical predecessor here is two indices back. The right neighbors bound
each record exactly. These placement assumptions are local to these rows.

The only FDE changes are the backward CIE distance at +4 and the actual
R_X86_64_PC32 RELA at +8 with addend zero. Both signed data-relative
header pairs are computed from the predicted addresses and header base.
No scored fields are inputs to those calculations. Replay checks every
byte including padding. Decoded CFA rows agree with stack depth propagated
over direct branches and fallthrough at 152 reader and 90 leaf instructions.
All seven reader calls have CFA rsp+192 with the return address and six
saved registers checked against push order. The linear epilogue ends at
0x3beb886 and later paths have the full frame again. The leaf's three
returns have CFA rsp+8. The traversal allows fallthrough after calls,
including panic calls, and checks structural consistency only.

Six single-bit corruptions of captured slices test the same comparisons
as the clean input, covering the search branch, direct call displacement,
leaf range, reader CFA offset and both header pointers.

## Limits

[Margin folds](../RE-007-node115-margin-folds/README.md) and
[foundation search](../RE-001-node115-foundation-map-search/README.md)
already register these text ranges. The earlier
[operand proof](../RE-007-i3916-risk-rebuild-available-operands/README.md)
still leaves a duplicate panic literal ambiguous. This experiment infers
a compatible inlining choice. It cannot identify original compiler flags
or nominal types. The two summary functions and reporter in opaque remain
placeholders. No financial scale, exception execution, complete linked text
identity or whole-node equivalence follows.
