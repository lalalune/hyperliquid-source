# RE-002 #3929 · Which Serde Expected tables survive linking?

RR04, foundation allocation, vendored-crates dependency. Linux x86-64
node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f8b2d5e869. All addresses are ELF VAs, ends exclusive. Static only.

## Observations

Five distinct diagnostics account for 4,327 complete Rust vtables in
.data.rel.ro. Every table has a RIP-relative LEA decoded from an FDE
start. [records.json](records.json) gives the load sites as pairs of
caller FDE start and LEA VA, the absolute source offsets in
[vtables.bin](vtables.bin), method addends and historical compared
bytes. [offline.log](offline.log) records raw linked compiler tables,
symbols, formatter bytes, literal targets and every target method FDE.

| Diagnostic | First table | Tables | Prior zero | Methods | LEAs |
|---|---|---:|---:|---:|---:|
| a tuple of size 2 | 0x63f8528 | 1,623 | 399 | 8 | 8,805 |
| variant identifier | 0x63f86f0 | 467 | 38 | 98 | 1,638 |
| field identifier | 0x63fbd40 | 1,560 | 117 | 191 | 6,233 |
| a sequence | 0x63fc7c8 | 474 | 131 | 8 | 2,340 |
| option | 0x63fc928 | 203 | 0 | 4 | 204 |

All 138,464 file bytes agree, including 34,616 zero-filled slot bytes.
The other 103,848 bytes agree without relocation. Every table has null
drop, zero size, alignment one and a single eight-byte R_X86_64_RELATIVE
at +24. [The historical object audit](../RE-002-node115-data-objects/)
had zero compared bytes for 685 of these objects (21,920 bytes).
This includes the 399 [earlier tuple results](../RE-002-i3929-elf-tuple-tables/).
That snapshot predates other evidence. No additive claim across packets.

## Comparison and interpretation

[build.sh](build.sh) reuses the [quantity probe](../RE-002-i3929-elf-quantity-tables/)
and the locked [RE-004 source](../RE-004-node115-priv-qty-visitors/harness/).
It links a PIE with retained static relocations. The generic tuple,
Vec, Option and derived struct and enum readers exercise serde_core and
serde_derive 1.0.229. The const suffix edit concerns private quantities.
Two fresh builds produced SHA-256
`847eca600125343608679d2c45a2ea759ac7fad39254b20a28eeb4c2891159c4`.
Rust 1.95.0, LLVM 22.1.2, ThinLTO, 64 units, O3, overflow checks.
No captured or rebuilt executable ran.

For each diagnostic [check.py](check.py) selects a linked table by
its R_X86_64_64 method symbol and zero addend, checks its matching
dynamic relocation and follows the formatter's PC32 to its literal.
It scans the node independently of the [candidate list](../RE-002-node115-serde-expected-tables-link/).
All 309 distinct target methods match a complete 25-byte compiler
function outside +14..+18. They tail-jump to write_str after loading
the literal and length. The raw linked count is 6,505/7,725 and the
non-field count is 6,489/6,489. Using the observed literal VA to
place PC32 yields 7,725/7,725. These assignments and the choice among
equivalent formatter copies use target addresses. They do not predict
link order. No additional code or literal windows.

Each table passes byte_progress.compare_data. Controls reject a
changed header word, nonzero slot, short table, omitted or moved
relocation, wrong addend, truncation of the method and shifted text.
A bit flip at each method byte fails placed equality. Only flips in
the four-byte displacement survive masking. The checker uses the
[orderbook single-method shard emitter](../RE-006-i3915-orderbook-expected-vtables/vtables.py)
with the foundation dependency allocation.

The 19,220 LEAs occur in 17,061 distinct FDEs. The search covers
RIP-relative LEAs with a final disp32 inside decoded .text FDEs.
Other reference forms, control-flow reachability, concrete generic
types, transitive callees, unwind equivalence and the integrated
link remain open. Shared diagnostics establish a family only. No
first-party or gate credit. Next compare the multi-reference
quantity formatters in this same PIE.

## Replay

From the repository root on Linux x86-64, Python 3.12.3, NumPy 2.3.5,
Capstone 5.0.7 and pyelftools 0.33. For regeneration only append
`--register` to the checker invocation and run `make catalogue`.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-expected-relro
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i79A work/i79B; do
    bash "$p/build.sh" "$d"
    sha256sum "$d/out/release/priv_qty_bin"
    python3 -B "$p/check.py" "$d" >"$d.replay"
    cmp "$d.replay" "$p/offline.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.

## Withdrawn windows on 2026-12-23

2761 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 2761 windows smaller.
