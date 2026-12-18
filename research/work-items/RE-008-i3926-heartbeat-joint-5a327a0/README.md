# RE-008 #3926 — both heartbeat collectors and their shared deque search

Linux x86-64 hl-node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component consensus. Reference tree `e8398345f8ca27a2cc60595f7031bc1f887f523a`.
All addresses are ELF VAs. Static comparison only. No additional windows
or gate changes.

## Evidence

The earlier `RE-008-i3926-heartbeat-pair-5a71d90` build matched the two
collectors but emitted 269 and 908 bytes for their callbacks. The question here is
whether one Rust build can simultaneously reproduce both collectors,
both callbacks and their shared helper bodies and unwind records.
The `both` build does so with the same Rust sources and a different
inlining policy. The two RE-001 foundation packets provide independent
comparisons for the callbacks.

The state call at 0x2e0a7f5 goes through RELATIVE slot 0x64e8718 to
0x5a71d90. Its first direct call reaches 0x4d55b50, which calls the
ratio collector at 0x4d55b90. The collector's two PLT32 fields at
+74 and +331 both reach 0x5a327a0. The comparison checks that both
local displacements land on the same rebuilt function. The callback
at 0x5a327a0 and the status check at 0x5a30130 have PLT32 fields at
+242 and +284 respectively. Both resolve to 0x57f8090 in the node
and to one symbol in the probe. The five indirect comparisons in this
search resolve to the memcmp GLOB_DAT slot at 0x64dfb50. The two
callbacks independently use that same import for the tree case.

The query at 0x5a71e20 calls 0x4d55380 at 0x5a71ec3. The call at
0x4d553cc reaches the fault collector 0x5b72830. Its fields at +74 and
+503 both reach the status callback. Both collectors call the same map
iterator three times and reach one reserve implementation at +405
and +641 respectively. The latter field is in an exception region
with landing pad +722. The preceding iteration and classification
share landing pad +724. The two earlier builder chains are documented
in RE-008-i3926-heartbeat-collect-5b72830 and RE-008-i3926-heartbeat-pair-5a71d90.

For an absent key the ratio projection returns no sample and the
status path returns tag zero. A zero denominator gives zero, a positive
one permits division and an invalid denominator reaches the assertion
at 0x466dc4. The status test for a high quotient precedes the strict
age comparison against 180 seconds. These interpretations follow the
matched source and the branch evidence in RE-008-node115-heartbeat-query-static.
Original type and field names remain unknown.

## Implementation and comparison

The probe reuses the sibling pair's Rust sources, its pinned base crate
and the same vendored Cargo.lock (SHA-256
`1e6b730935ac37c4f3fc0eb81f3107f60adf88d9889fc6e8fe601cc9b1c97899`).
All probes use five root codegen units and ThinLTO except the sibling
pair's separate 16-unit control. The only change between j10 and j25 is LLVM cold-callsite-rel-freq.
In j10 the 605-byte ratio collector calls finish_grow directly through
the field at +463. In j25 the 558-byte collector calls the shared
do_reserve_and_handle at +405, which in turn calls finish_grow at +96.
Both callbacks and the deque search retain identical object bodies
across this change. Both configurations emit 825 bytes for the fault
collector with a direct finish_grow call at +686.

The `both` build sets LLVM alwaysinline on the local monomorphization of
L1Map::get, uses an inline threshold of 120 and a memory access cost
of 16. This keeps the lookup inside each callback and leaves reserve
out of line in both collectors. The attribute names a Rust symbol in
the probe. No target bytes or target addresses enter compilation.
The `pad` control changes the last two parameters to 128 and 18.
The fault collector has identical object code and relocation records
in these builds. The control's CFA program ends with four additional
DW_CFA_nop bytes. The comparison requires the full untrimmed program
and all four LSDA ranges in the positive case. These experiments show
sufficient conditions. The original compiler options remain unknown.

| Complete FDE, end exclusive | Bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x5a71d90..0x5a71e1d | 141 | 133 | 133 |
| 0x5b80ea0..0x5b810ce | 558 | 522 | 518 |
| 0x5b72830..0x5b72b2e | 766 | 730 | 726 |
| 0x5138730..0x5138946 | 534 | 518 | 518 |
| 0x5963a10..0x5963a9e | 142 | 132 | 130 |
| 0x5963650..0x5963739 | 233 | 221 | 217 |
| 0x5a327a0..0x5a329d8 | 568 | 551 | 548 |
| 0x5a30130..0x5a305da | 1194 | 1119 | 1110 |
| 0x57f8090..0x57f825b | 459 | 444 | 439 |

Of 4,595 bytes, 4,370 are equal before placement and all 4,339 outside
relocations agree. Zero raw-identical bodies. Nine of nine reproduce
after placing the 64 four-byte ELF relocations with addend -4. Object and linked probe
frames agree with the target including CFA padding and exception tables.
The verifier reads object relocations, checks linked destinations and
reuses the prior packet's iterator, allocation and PLT checks. The two
callback objects also equal the archived RE-001-node115-foundation-ema-lookup
and RE-001-node115-foundation-latency-status bodies. Their relocation
records supply independent expected operands. The log gives every
offset and destination. One-bit mutations at every callback byte must
fail outside the masks, changed destinations inside the masks are
checked separately and truncated callbacks fail.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3,
pyelftools 0.33. No probes or captured executables are run.

```sh
d=research/work-items/RE-008-i3926-heartbeat-joint-5a327a0
for i in 1 2; do
    dir=work/it16/clean$i
    bash "$d/build.sh" "$dir"
    python3 -B "$d/check.py" "$dir" >"$dir/result.log"
    cmp "$dir/result.log" "$d/offline.log"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The builder 0x4d55b50 and consumer 0x4e3dfb0 remain projections with
1048 vs 354 and 847 vs 630 bytes. The diagnostic source locations
differ in the probe. ema_tracker.rs is 18:9 against 58:13 and
file_mod_time_tracker.rs is 19:13 against 62:13. The referenced data
are not claimed equal. Formatter and report code, chrono, panic and
allocation callees, runtime imports, vtables outside these bodies and
whole-module layout remain open. Next check whether the shared
heartbeat row layout also reproduces initialization at 0x5a71aa0.
