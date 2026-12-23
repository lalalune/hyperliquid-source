# RE-010 #3919 · Exchange reserve utilization and yearly rate on node #115

Linux x86-64 ELF VAs, half-open. Base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.
Authenticated artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Non-UI. Static offline work only.

## Evidence

Can the live reserve record feed both binary64 readers with identical code and
independently placed constants? [reader.rs](reader.rs) adds a packed-record
utilization reader here. [verify.py](verify.py) builds it and the current
exchange yearly reader. [offline.log](offline.log) records unlinked hex,
all differing offsets, ELF RELA fields, peer bytes, consumer evidence,
controls and final hashes. MANIFEST.sha256 covers these files and this report.

| Coordinator candidate | ELF interval | Object equal | Prior placed | Now |
| --- | --- | ---: | ---: | ---: |
| node115-fp-w4-36a09f0 | 0x36a09f0..0x36a0b25 | 293 | 305 | 309/309 |
| node115-fp-exchange-yearly-f64-36a0d80 | 0x36a0d80..0x36a0fd6 | 558 | 594 | 598/598 |

Both original object hashes and both partly placed slices from
[the prior comparison](../RE-010-i3919-exchange-rodata-got-placements/linked-comparison.json)
are checked. The two new PC32 placements close offsets 278 and 472 respectively,
eight additional raw equal bytes, zero added extent. No masks or registry changes.

## Observations

* The current projected BoleReserve method emits 307 bytes. The new entry takes
  the actual exchange ReserveRecord, reads little-endian words at 0x40/0x58
  and 0x60/0x78, rounds debt up and deposits down, checks narrowing before
  clamping and divides the scaled integer by 1e14. It uses the existing
  [RE-007 error types](../RE-007-node115-stream-e2-logic-byte-matches/lib.rs).
  A trial using the live share helpers with converted errors reached 309 bytes
  but differed at +106..+110 inclusive in branch and error assignment order.
  Keeping the inner arithmetic in the same error type removes that difference.
* FDE offsets are lookup hints. Decode .eh_frame and traverse direct branch
  successors from each entry, treating calls as fallthrough within the extent.
  Both readers tile their entire FDEs with 97 and 167 instructions. For peers
  only reachable sites are required. Stop at the final call of 0x2f0f3b0.
* Thirteen .rodata copies encode the divisor. In the caller at 0x2f0f3b0,
  0x2f0f7fd loads xmm1 for the immediately following divsd and 0x2f0f8b3
  divides directly. Three divsd operands in the separate reserve vote
  [LTV conversion](../RE-010-node115-reserve-vote-text/README.md) agree.
  These five RIP references select 0x459378 before comparing either reader.
  The compiler's two 16-byte conversion vectors each occur once.
* The sole GOT RELATIVE slot for the [foundation division helper](../RE-002-node115-compiler-runtime-source-cohort/build-results.json)
  is 0x64dfaf8. Check its 190-byte callee hash and all ten calls. Evaluate
  each object field as destination plus addend (-4) minus field VA. For
  GOTPCREL the destination is the slot. Only emitted RELA fields are resolved.
* 0x38e686a calls through 0x64e8d50 with output at rsp+16, tests tag 1
  and multiplies by the success double at rsp+24. 0x2f0f6cc calls through
  0x64e7198 with r13 in rdi and saves xmm0 at rsp+56, reloaded into xmm7.
  Both slots resolve via .rela.dyn to the respective reader.

## Replay and controls

Run at repository root with the FDE index and cached locked dependencies.
The verifier invokes Cargo +1.95.0 offline locked release with two jobs,
rustc +1.95.0 edition 2021 -O and GNU ar. Exact options are in build().
The compiler warnings go to ignored work/. No captured code runs.

```sh
set -eo pipefail
P=research/work-items/RE-010-node115-close23-exchange-proof
python3 "$P/verify.py" 2>work/c23build.log | diff -u "$P/offline.log" -
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

After authentication a flipped low bit in the peer-selected data fails the
scale check. Repeating each relocation comparison with another real copy
at 0x478f58 fails raw identity despite identical floating-point data.
Base make doctor passed. Base make verify verified imports then failed
verify_packets on src/node115-frame-stream/src/lib.rs. Earlier checkout
f9da05f51bbdb6ffc24375b003743eac78660f8a failed on src/node115-agent-erase-state/nonce.rs.
The refresh renumbered local constant labels. The log uses literal bytes
in place of compiler-local names, with all code and displacement bytes retained.

## Interpretation and limits

The shared constant placement is a prediction from separate code, confirmed
by both full comparisons. The ABI evidence supports the observed result
fields only. The original error enum, unused payload and linker policy remain
unknown. A separate LTV trial matched 245 bytes in length but differed in
the half-scale comparison and arithmetic scheduling. It supplies no identity
credit. The previous whole-exchange reset wrappers are disjoint.

At the base, joining mapped inventory (start_va,end_va) to catalogue windows
(start,end) yields 387 exchange implementation, 82 other implementation,
42 dependency and 281 absent exact pairs out of 792. Bracketed leads and
cross-component callees still require ownership evidence. The component
summary separately counts 1,040 implementation windows, 280 raw equal,
1,466,581/1,537,482 equal bytes, with eight non-relocation mismatches in
0x40630d0. Investigate those operands separately. Neither population defines
the full module. Outbound closure, remaining data, unwind equivalence and
whole-image layout are open. Identity stays false.
