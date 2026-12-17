# RE-001 #3929 — parser entry to parse_opt

Foundation / node runtime dependency. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9243cbff1df8149e41b9eb3391e8dd5e3fcb5af3. MIT analysis,
compiler output from clap 2.34.0 (MIT) under upstream terms.

## Reproduce

Change types: non-ui

Test results: Linux x86-64, rustc and cargo 1.95.0, Python 3.12,
Capstone 5.0.7 and binutils 2.42. From repository root with cached crates

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/parse-opt-link
bash "$q/../argv-parser/build.sh"
python3 -B "$q/check.py" >work/opt.log && cmp work/opt.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) contains compiler and linked
hex, FDEs, witness counts and samples, target edges, field controls
and final JSON. Static analysis of two locked ThinLTO release builds
with overflow checks and saved objects. No captured execution.

## Evidence

The preceding argv-parser packet ends at parser entry 0x1630c90.
Its 0x1631c90 call and the short-option path via 0x163180c to
0x16300c0 converge on slot 0x64e1c58 (ELF RELATIVE to 0x163a070).
The latter path names parse_opt at compiler field 2373. FDE
[0x163a070,0x163a4a8) maps to file offset 0x1639070.

## Implementation and comparison

Both objects reproduce wave 5 bytes at archive offset 40731.
Use clap-alloc-roles local_index over .text FDEs starting in
[0x162c800,0x1676000). It substitutes archived compiler code for
the measured entry and excludes it from reference discovery.
For witnesses only, zero each compiler relocation field for
candidate discovery and reapply every field before accepting.
Require a single destination per referenced symbol and kind.

The earlier clap-single-value-pair proof used parse_opt itself
to select needs_more_vals. Avoid that dependency by following
disjoint calls to both add_val_to_arg instances. Three fields
each select a single inner method. The chains are

- 0x162fc50 → 0x1636270 → 0x16671a0 (f320a9eca589e913)
- 0x162f9c0 → 0x1636080 → 0x1667370 (492c1b81be8602ca)

This distinguishes usage even though both final templates match
both positions. It predicts field 694 without consulting its value.
The vtable at 0x6405b40 has matching 248-byte unrelocated storage.
Its method identities remain open. The Location at 0x6406a90 has
matching osstringext.rs line 151 column 58 but the path lengths
differ (94 versus 61). No data byte credit.

## Results and limitations

Replace node115-rust-vendor-w5-vendored-crates-163a070 in place.
1001/1080 raw becomes 1080/1080 after 13 GOTPCREL, five PLT32 and
three PC32 fields. No masks. All 21 wrong placements (including
the competing helper), shift and truncation fail. Annotate the
f320 role at 0x16671a0 without duplicating its existing interval.
No first-party or milestone gate. Next isolate the 24-byte extent
difference at 0x1630c90 around its two option paths.
