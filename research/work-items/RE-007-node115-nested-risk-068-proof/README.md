# RE-007 #3916 · #115 notional collector unwind ownership

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Boat fast-forward was
blocked by unrelated checkout changes. At origin/main
35e1f98ed210f6f29a098700b47c42a10d8479a0 the assigned Rust tree had zero
diff and byte-coverage.json had no window overlapping [0x3db8470,0x3db8983).
All addresses are ELF VAs. Static offline analysis only.

## Question and prior work

Which exceptions in the actual caller of share can trigger output cleanup?
src/node115-risk-ntl-share/bin/Cargo.toml builds recon. Its main calls
ntl_share_l1::anchor, a black-box build probe with an empty vector. The
adapter calls share and uses a stand-in quantity_alert. Neither the probe nor
the stand-in identifies a production caller. RE-007-node115-risk-ntl-share
reports 496/548 raw equal with 14 relocation fields. The upstream
RE-007-node115-part-risk-04-proof already uses inline peers for placement.
RE-007-node115-notional-collector leaves unwind open after modeling the
successful flat-span path. This packet adds verify.py, offline.log, this
description and a relative manifest to bind the caller's exception table.
No compiled excerpts, normalization, new byte membership or gate changes.

## Observed

The verifier reads three actual .eh_frame entries at indexed offsets, decodes
all 1,989 text bytes and checks local jump targets. The caller FDE points to
33 bytes at .gcc_except_table (VA 0x30ca84). The omitted LPStart selects
the FDE start. All five unsigned LEB128 call-site rows have action zero.
Each of 12 calls lies wholly in one row. Six select nonzero landing pads.

* The first iterator call, share at 0x3db8525 and the 128-byte allocation
  have no local pad. The first nonzero tag leads to copying two 16-byte
  payload halves and storing 4, pointer, 1 at rsp+0,+8,+16.
* The later call to the same iterator selects 0x3db895c. Growth and both
  overflow reports select 0x3db895a. The inline unwrap and bounds sites
  select 0x3db895e. These last four diagnostic calls select the same slots
  as share, including two RELATIVE bindings to 0x4524e40. The allocation
  error call, cleanup helper and resume have no local pad.
* Both jump pads join 0x3db895e. The CFA is rsp+272 at all six sites and
  the cleanup points. Normal CFG traversal treats allocation failure at
  0x3db8954 as nonreturning and checks dominance by removing each initial
  header store separately. Growth receives rsp, additional count 1,
  alignment 8 and stride 32. On its success path 0x43bd910 writes back
  pointer and capacity to that same header. Normal completion transfers
  the three words to the result.
* Cleanup saves rax in rbx, skips the helper for a zero first word, otherwise
  passes the current pointer, first word shifted left five and zero to
  0x64df4a0 (RELATIVE to 0x635de30). Both paths forward saved rax in rdi
  to the PLT jump for _Unwind_Resume. The log retains the table, exact
  call mapping, raw cleanup instructions and controls.

## Interpretation and limits

The common pad releases the partial output by capacity times 32, independent
of initialized length. It uses the updated header after successful growth.
The early share call precedes this ownership transition. Landing metadata
does not establish that a given helper throws or that zero capacity is
reachable. The release role is inferred from arguments and control flow.
Allocator internals, iterator internals, rollback of accumulator effects,
runtime unwinding and full caller Rust identity remain unproved. Coordinator
candidate for caller unwind evidence only. No full-scope acceptance claim.

## Replay from root

```sh
p=research/work-items/RE-007-node115-nested-risk-068-proof
python3 "$p/verify.py" > work/068-replay.log
cmp "$p/offline.log" work/068-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Python with Capstone 5.0.7 and pyelftools 0.32. Controls reparse in-memory
copies after digest validation. Redirecting the iterator to resume, halving
the byte stride and using length as pointer each fail their specific check.
No target execution or on-disk mutation. make doctor passed (analysis ready,
exact rebuild unavailable). make verify passed import checks then stopped
in verify_packets.py on tools/blob_file_report_115.py (local f14f82d1,
expected 5562be18, upstream 5562be18). Logs in ignored work/068doctor and
work/068verify. No unrelated checkout repair or public PR queries.
