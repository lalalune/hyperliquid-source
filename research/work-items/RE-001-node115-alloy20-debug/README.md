# RE-001 #3929 · Alloy 20-byte Debug at 0x1450870 and 0x26a0fd0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference e513b96f88, foundation allocation, empty S3 rows 398 and 26477.

## Observations

Both full .text FDEs set edx to one and tail-jump to 0x144fb50.
Only the second loads rdi through rdi first. The methods have
R_X86_64_RELATIVE references at the following ELF VAs.

| Interval, exclusive end | Slots following drop, size, align | Header | Additional slot |
|---|---|---|---|
| 0x1450870..0x145087a | 0x644b208 and 0x64740b0 | 0,20,1 | 0x64dfba8 |
| 0x26a0fd0..0x26a0fdd | 0x644f1c8 | 0,8,8 | none |

[Two builds](offline.log) of the [probe](addr.rs) with the existing
locked Alloy 1.5.2 and const-hex 1.14.0 reproduce the concrete Debug
method (vendored-crates, 6/10 raw) and core Debug for a reference
(rust-core, 9/13 raw). Each field is PLT32, four bytes at +6 and +9
respectively, addend -4. The same compiler fmt_hex symbol receives both.
All 15 non-field bytes match. Changing one bit at each non-field byte
breaks comparison. Each field mutation survives masking but fails the
jump check. CIE and CFA match, no LSDA, one-byte-short ranges fail.

## Attribution and limits

The [helper comparisons](census.json) establish a 20-byte lowercase
hex encoder with prefix enabled. At 0x144fb50..0x144fe2a the compiled
fmt_hex has 717/730 raw and 714/714 outside four fields. The references
are two CPU detection slots 0x64dfa60 and 0x64dfa68, digit alphabet
0x455d40 and SSSE3 encoder 0x144ff90. The latter matches 307/319 raw,
303/303 outside four fields, with mask 0x4503b0 and alphabet references.
Both helper CFA streams differ by four trailing zero bytes. The checker
records both streams and rejects any other difference. Neither helper
is registered here. The former has a nonempty S3 attribution and the
latter already has a window.

The concrete FixedBytes<20> and Address implementations have identical
bytes and field shape. Exact receiver names and original crate versions
stay open. LowerHex emits 14 bytes. A separate probe with the locked
node115-l1-block-number-precompile graph (Alloy 1.7.3 and const-hex
1.20.0) gave 84 and 87 bytes for the two Debug methods. Reproduce that
exploration by substituting that manifest for the b256-display manifest
in the build command with a fresh output directory. No credit for
twins, feature detector internals, descriptor consumers, complete
placement or whole-node identity. Next trace consumers of 0x64dfba8.

## Reproduce

From repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3 and
pyelftools 0.33. No captured executable or probe runs.

    p=research/work-items/RE-001-node115-alloy20-debug
    m=research/work-items/RE-001-node115-b256-display/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo +1.95.0 fetch --locked --manifest-path "$m" --target x86_64-unknown-linux-gnu
    w=$(mktemp -d work/alloy20.XXXXXXXX)
    for d in "$w/a" "$w/b"; do bash "$p/build.sh" "$d"; done
    python3 -B "$p/census.py" "$w/a" "$w/b" > "$w/replay"
    diff -u "$p/offline.log" "$w/replay"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

Initial capture adds --write to census.py then --register to register.py
and runs make catalogue.

## Registration

0x1450870 has since been registered as node115-i3929-p01apb-1450870. It stays
here as a compared control without credit.
