# RE-001 #3929 — Buffered ABCI response writer at 0x5483230

Component abci. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9f15b1b44e. This checks one unattributed S3 extent and
reuses the independent [response model](../RE-001-node115-abci-nested-response/pair.rs).
The question is whether the same model also accounts for the Vec writer.

## Reproduce

From the repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0 (59807616e, LLVM 22.1.2), readelf 2.42, Capstone 5.0.7 and
pyelftools 0.33, run these offline checks in fresh output directories.

```sh
p=research/work-items/RE-001-node115-abci-buffered-response
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/buffered-a work/buffered-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
```

Initial capture used --record then --register. No target or probe execution.
[build.sh](build.sh) uses the RE-006 orderbook TWAP harness lockfile,
temporary copies of rmp 0.8.14 and rmp-serde 1.3.0, public FallibleWriter
visibility and inline hints on both container headers and marker handling.
ThinLTO uses eight codegen units, opt-level 3, overflow checks, import
limit 100 and codegenprepare. The direct writer's build emitted only 603
bytes here. Combining the two markers explicitly gave 670 bytes and
cached the named flag. Keeping the vendor branches separate with the
new inline hints gave 598 bytes at six units and 664 at eight.

## Evidence

ELF VAs throughout. The .text FDE at 0xf835c8 covers
[0x5483230, 0x54834c8) with no LSDA. The ABCI collection route in
RE-017-abci-result-digest-115 includes 0x531bff0. Calls at 0x531c0a8
and 0x531c1c9 reach 0x531e200. All five direct calls from that FDE to
this writer occur at 0x531e68e, 0x531e889, 0x531e9cd, 0x531ea3e and
0x531eb1d. Increments at 0x531e8a1 and 0x531ea56 advance r12 by 64.

The byte at serializer offset 27 selects 0x82 or 0x92. Named mode
stores `user` at 0x5483295 and `res` at 0x5483351 and 0x5483356 as
little-endian immediates. The comparison at 0x54832ae tests row byte
40 for zero. The present path passes row+41 and the seven-byte
`Address` literal at 0x935ee7 to 0x52f15d0. Both paths to the result
serializer (0x54832f6 and 0x5483369) call 0x5922bd0. This supports
the same optional address and opaque result layout seen at 0x54835f0.
The Rust model's 20-byte address and five-word payload witness this
layout. Exact private types and result semantics remain unresolved.

## Comparison and limits

[objects.bin](objects.bin) holds the unchanged compiler symbol.
[records.json](records.json) retains hashes, raw differences, caller
edges, CFI and each placement. Raw equality is 632/664 and all 624
fixed bytes match. One PC32 literal and nine PLT32 calls occupy ten
four-byte fields with addend -4. Placing them at observed destinations
reproduces 664/664. All 14 decoded CFI rows agree after PC rebasing
and whitespace normalization. The checker rejects a bit flip in every
byte and a one-byte truncation (665 controls). Replay normalizes
compiler symbol suffixes using the runtime-config-rmp helper.

No vtable or indirect call appears in the extent. The six reserve
calls reach 0x5963a10 (142 bytes, zero fixed differences). The address
helper differs in length (560 vs 219) and the opaque result helper
differs (421 vs 1267). No helper, helper unwind, final link or gate
credit. Next identify the result variants in 0x5922bd0.
