# RE-006 #3915 · Linking both directions of BookUserState conversion

Orderbook. Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a2810ac4bb. Static only. No gate or extent change.

## Evidence

The reader and writer use different maps to construct the missing half of
a record. Can the same market assignment predict the collector and drop
in both directions? The four previous windows used arbitrary market
labels on the output side. Keep their original Rust layouts and code.
The market column here follows the binary callers, independently of
the probe crate names and word signedness.

| ELF VA range, exclusive end | Market inferred | Direction | Collector | Drop | Raw | Placed |
|---|---|---|---|---|---:|---:|
| 3877250..387738d | spot | read | 3bcc180 | 38ef2b0 | 296 | 317 |
| 3877390..38774cd | perp | read | 3bcc2e0 | 38ef150 | 296 | 317 |
| 38774d0..3877640 | spot | write | 3bcbc80 | 38ef6f0 | 347 | 368 |
| 3877640..38777b0 | perp | write | 3bcb1f0 | 38ef560 | 347 | 368 |

All offsets below are hexadecimal instruction starts unless marked as fields.
At 3c13960, +1062 loads spot_books and +1087 loads Books. Follow calls
+109b and +ef. For perp_dexs and PerpDexs at +100f and +1034, follow
+1048, +ec, +b4, +ef instead. From the two Book writers take +1cc,
+10d and +450 to 38cf3b0 and 38cf970. Both reference b r U u. Their
+2a calls the output converter. Both +30c and +3e2 reach the same
156-byte [cleanup](../RE-001-book-cleanup-38fe710/). Its +89 and +4e
agree on the 349-byte legacy drop and +3d and +7d agree on the
388-byte current drop. The writer probe called perp therefore matches
the spot path, and the one called spot matches the perpetual path.

The [reader paths](../RE-006-book-user-state-194c500/) supply 31a8300
and 3157750 through +194 in 372a070 and 3734590. Their +1e0 calls the
input converter. Use only outside references for the 24 operands.
The read converter collects into the current map. From the reader take
+3f8, +135, +26e to the 450-byte collector for that map. The write
converter collects legacy entries. Follow +2f9, +135, +257 to the
509-byte peer. Compare five direct calls per peer against all 187
346-byte FDEs. In each search +a7 alone selects one candidate.
The other four destinations agree as well. offline.log gives the full
paths, signatures and survivor counts. The cleanup's set drop agrees
with reader +4ed. The allocator, unwind and cleanup panic references
come from reader fields +a50, +1d95 and +1b58.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12, pyelftools and
Capstone. Run from repository root with fresh build directories.
Use both earlier MIT probes unchanged, each with first and repeat
ThinLTO builds, 16 CGUs, opt-level 3, overflow checks and saved objects.
Only the read probe sets LLVM inline threshold 160. No executable runs.

~~~sh
p=research/work-items/RE-006-book-convert-3877250
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in book-return book-user; do
    q=research/work-items/RE-001-node115-residual-$n
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    bash "$q/build.sh" work/i89/$n
    python3 -B "$q/check.py" work/i89/$n
done
python3 -B "$p/convert.py" >work/i89/replay.log
cmp "$p/offline.log" work/i89/replay.log
~~~

Use convert.py --write --register to regenerate comparison.json and
placed.bin and invoke the existing registry updater. Then run make
catalogue and make verify catalogue-check.

## Comparison and limitations

The original [read](../RE-001-node115-residual-book-return/) and
[write](../RE-001-node115-residual-book-user/) checks reproduce the
raw objects, CFI comparisons and 28-byte LSDAs. previous.json preserves
the four registry inputs. Apply S - 4 - P at four PLT32 and two GOTPCREL
fields per object. Agreement rises from 1,286 to 1,370 of 1,370 bytes
with zero masks left. All four full FDEs agree after placement.
The verifier rejects one bit flip at each byte, eight wrong lengths
and eight independent substitutions of the other market's drop or
collector. This uses peer layout in #115. It does not reproduce the
linker or establish helper bodies, exact payload types, filter semantics,
unwind placement, data or whole-program equivalence. Next test whether
the decoder harness can emit the same converters with real field types.
