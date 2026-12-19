# RE-010 #3920 · PerpDex JSON decoding and vector cleanup

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. The
[registry inventory](../RE-007-node115-dex-registry-function-inventory/)
identifies 0x4042ae0 by its own type. The two additional comparisons
are dependencies. No progress gate requested.

## Evidence

The [array reader packet](../RE-001-node115-residual-perp-json/)
qualified only the middle visitor. It reported 646 versus 710 bytes
on the way in and 8,583 versus 8,695 on the way out. One locked
Rust probe now reproduces both complete bodies, the middle visitor
and the result cleanup at both exceptional exits of the sequence reader.

| ELF interval | FDE / LSDA | Raw object | Outside RELA | Allocation |
|---|---|---:|---:|---|
| 0x3fc7310..0x3fc75d6 | 0x1283ea8 / 0x31c3f0 | 603/710 | 602/602 | vendored-crates |
| 0x38b0f10..0x38b113d | 0x121d470 / 0x2cf86c | 495/557 | 489/489 | prior comparison |
| 0x4042ae0..0x4044cd7 | 0x12874a0 / 0x3222a0 | 8184/8695 | 8159/8159 | dex-registry |
| 0x3f26290..0x3f2639f | 0x1275c14 / 0x312adc | 240/271 | 239/239 | rust-core |

The rel32 at 0x3fc7310 +195 selects 0x38b0f10. The visitor supplies
PerpDex at 0x7c89bb and the four field descriptors at 0x6483dc8 to
0x4042ae0 via +194. Its 512-byte stride agrees with the
0x200-byte result copy in the decoder. The 14 signed
entries at 0x7c02c8 dispatch on key lengths 5 through 18. The exceptional
lengths 5, 12, 15 and 18 select comparisons for books, twap_tracker,
funding_tracker and perp_to_annotation. Other entries lead to +784.
The descriptor order is books, funding_tracker, twap_tracker,
perp_to_annotation. The object references 0x3f81d30 via +1656 and
+2105 on the map and positional paths. The two references at +601
and +616 of 0x3fc7310 name the same cleanup for
Result<Vec<PerpDex>, serde_json::Error>. Its normal and cleanup loops
both call 0x3d90a50. Each physical interval is counted once.

## Implementation and controls

[build.sh](build.sh) adapts the MIT residual-perp-json probe at
8601f56194. The source is the [RE-008 state harness](../RE-008-alt-state-type-decoders/harness/state/)
tree e9909bdef94d27cbdb1330103c27ebc174d01f81, copied under work/.
Private modules restrict unrelated generic consumers. The entry retains
serde_json::from_str for Vec of PerpDex and the existing io-drop-value
consumers. Replacing the Books tuple wrapper with Vec<Book<PerpMarket>>
changes the temporary used for the array reader. With the wrapper the
map path uses rsp+0x120. With the direct vector and in the target the
same call writes at rsp+0x60. The type spelling and the original cause
of inlining are inferences.

[Negative builds](controls.log) keep the wrapper. Without the I/O consumers,
the 8,583-byte object has 133 fields and the original negative SHA-256.
Retaining the consumers exposes the I/O error representation drop and
gives 8,647 bytes with 134 fields. Only the direct vector qualifies here.
The 1.0.154 experiment also matched the instruction bytes outside RELA
with the direct vector, but read.rs line 597 disagrees with target line
570 at 0x647dd08. This build uses vendored serde_json 1.0.152 as in
[the Hip3 comparison](../RE-010-dex-hip3-json/). Its preserve_order
feature needs indexmap without the later foldhash dependency. The
temporary lock SHA-256 is
`78dbedf3409244a65b543ef0ac945cf7a2155a9ec059f354e905b79675565f3b`.
The other three locations agree at de.rs lines 1750, 1838 and 1849.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools
0.33, rustc 1.95.0 (59807616e), LLVM 22.1.2 and the locked offline
dependencies. Each build needs a fresh directory directly under work/.
No probe or captured executable runs.

~~~sh
p=research/work-items/RE-010-dex-perpdex-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in one two; do
    bash "$p/build.sh" "work/perpdex-$run"
    python3 -B "$p/census.py" "work/perpdex-$run" >"work/perpdex-$run.log"
    cmp "$p/offline.log" "work/perpdex-$run.log"
done
for mode in baseline wrapper; do
    bash "$p/build.sh" "work/perpdex-$mode" "$mode"
done
python3 -B "$p/census.py" --controls work/perpdex-baseline work/perpdex-wrapper >work/perpdex-controls.log
cmp "$p/controls.log" work/perpdex-controls.log
objdump -d -Mintel --start-address=0x4042ae0 --stop-address=0x4044cd7 artifacts/node/115/hl-node
~~~

Both builds use four Cargo jobs, checked overflow, release opt-level
3, v0 symbols, save-temps, path remaps and a ThinLTO link with 16
codegen units. Replay compares [unlinked sections](bodies.bin),
[records](census.json) and [output](offline.log). To regenerate use
`--write` after the build directory, then invoke census.py with
`--register` alone and run `make catalogue`. Registration delegates
to RE-008-alt-state-decoders.

## Limits

The three new STT_FUNC bodies cover 9,676 bytes. Of these, 9,027
agree raw and all 9,000 outside 169 four-byte PC32, PLT32 and
GOTPCREL operands agree. Every displacement has addend -4. The
recorded target destinations reproduce placement. These are measured
bindings, not an independent link prediction. The verifier checks the
CIE, CFI with trailing zero padding, LSDA, symbol edges, GOT slots,
memcpy and unwind imports, the switch and 18 other constants. It checks
the expected descriptions through vtables 0x64805c0 and 0x647e5b8.
Entry corruption and every single field omission break qualification.
Flipping a displacement bit survives masking but fails placement.
Only private LLVM numeric suffixes are removed from the report.

Of 38 other helper destinations, 23 qualify in this probe. Nine have
different extents and six have no local comparison, including vtable
method 0x5c4f180. The full list is in offline.log. No additional credit
for helper comparisons or existing registrations. Transitive calls,
runtime behavior, full build provenance and whole-component identity
remain open. Next isolate the 719 versus 735 bytes at 0x3f81d30.
