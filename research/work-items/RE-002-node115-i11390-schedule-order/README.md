# RE-002: three issue-11390 partial rows differ from rustc 1.95.0 code only in instruction order (localizes, #11390)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: observation. Static analysis and own rustc 1.95.0 builds; the captured binary is never run.
Nothing is registered or re-credited here: the three windows stay unmatched same-extent candidates.

## What the committed outputs show

[offline.log](offline.log) and [records.json](records.json) come from `sched.py`. Instructions are compared after
normalizing link-time values (RIP displacements, direct branch and call targets, the `fs:` TLS offset).

| Window | Bytes | Candidate | Normalized multiset equal | Positions out of order |
| --- | ---: | --- | --- | ---: |
| `0x22f3160` std `Once::call_once_force` closure | 535 | wave2 harness body | yes | 7 |
| `0x29aef60` std `Entry::or_default` | 766 | wave2 harness body | yes | 4 |
| `0x144dd50` alloc `RawVecInner::finish_grow` | 134 | wave2 harness body (16-byte element) | no: `shl 6`/`shr 0x3a` vs `shl 4`/`shr 0x3c` | 2 |
| `0x144dd50` alloc `RawVecInner::finish_grow` | 134 | this probe, `Vec<[u64; 8]>` | yes | 2 |

So for all three rows the right instructions are known and only their order differs: two stores swapped
(`0x22f3160` at +0xec and +0x1c5, `0x29aef60` at +0x126) or `mov r15d, 1` / `or cl, al` swapped
(`0x144dd50` at +0x26). The `finish_grow` copy at `0x144dd50` is the one specialised for a 64-byte,
8-aligned element; its only caller is `grow_one` at `0x144dcf0` (88 B), which in #115 has `grow_amortized`
inlined. Every probe build keeps `grow_amortized` out of line, so the remaining difference is most likely
codegen-unit context, not a compiler flag.

[sweep.log](sweep.log) records seven probe builds (default, `-Coverflow-checks=on`, `-Cpanic=abort`,
`-Cdebuginfo=2`, `-Ctarget-cpu=x86-64-v2`, `-Ccodegen-units=2`, `-Ccodegen-units=16`): each gives a
134-byte `finish_grow` with `mov r15d, 1` directly after `seta cl`, the probe order, not the #115 order.

## Probe

[probe.rs](probe.rs) stands in for `tikv-jemallocator` 0.6.0's `GlobalAlloc` (same `layout_to_flags`, `assume!`
hints and `_rjem_*` calls; #115's `finish_grow` calls `_rjem_malloc` and `_rjem_realloc`). The real crate built
with cargo gives the same 134-byte body with the same order (not committed). [build.sh](build.sh) rebuilds the probe
and writes [finish_grow.bin](finish_grow.bin) and [finish_grow.json](finish_grow.json).

## Unknowns and next step

- Which codegen-unit neighbours make LLVM inline `grow_amortized` and pick the #115 order. Next: read the unit of
  `0x144dcf0` with the codegen-unit simulator of RE-012-node115-tcp-write-polls.
- The two std rows need their real closure and map types; the wave2 candidates already have the right instructions.

## Reproduce

```sh
P=research/work-items/RE-002-node115-i11390-schedule-order
sh $P/build.sh && git diff --exit-code $P/finish_grow.bin
python3 $P/sched.py
python3 tools/run_tests.py --only tests/test_node115_i11390_schedule_order.py
```
