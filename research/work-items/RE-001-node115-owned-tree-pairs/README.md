# RE-001 #3929 · Collecting owned B-tree entries into pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, rust-alloc dependency. Source base 80ec0ff75d.
Do the two empty-attribution S3 rows consume the trees passed by the
map conversion paths, including cleanup of unconsumed values?

## Evidence

All coordinates are ELF VAs. The verifier derives the complete .text
FDEs, checks their ends against S3, and decodes the calls from the
start of each caller. See [records.json](records.json) for FDE offsets,
exception bytes, object symbols, hashes, raw differences and destinations.

| FDE | Caller and call | Key address in node | Value address | Output stride |
| --- | --- | --- | --- | --- |
| 0x5b94eb0..0x5b951d0 | 0x4dcab10 at 0x4dcabb3 | +0x4d8 + 8i | +112i | 120 |
| 0x5b9d790..0x5b9daa5 | 0x4dcf140 at 0x4dcf1f1 | +8 + 8i | +0x60 + 104i | 112 |

Both callers test the count against 32, clear the source root and count,
and pass the stack iterator to the collector. The first caller has a
[separate L1Map::entry comparison](../RE-008-node115-l1map-entry-global-layouts/README.md).
Both collectors size the allocation from iterator +64. They test the
returned handle for null and the first value word for the signed minimum
via negation overflow. The main loop moves key and value into consecutive
pairs. The tail walks remaining handles and calls value drop.

## Implementation and comparison

[pairs.rs](pairs.rs) uses BTreeMap::into_iter and Vec collection. The row
names denote layout probes. The first drop frees two buffers, a nullable
buffer at +72 and a vector at +48. The second frees three buffers with
16-byte elements and a vector at +80. Both nested loops step by 24.
These observations support the String and Vec stand-ins. Nominal types,
signedness, source representation attributes and unused fields are unknown.
With 16 codegen units the initial probes measured 796 and 780 bytes and
called drop_key_val. Four units expose the value address calculation and
the two value drops. The default Rust layout for the second stand-in
matched the collector but missed three bytes of its value drop. Explicit
field order also reproduces that helper.

| Start | Raw equal | Equal outside fields | Compiler fields | Equal LSDA |
| --- | --- | --- | --- | --- |
| 0x5b94eb0 | 736/800 | 728/728 | 18 | 80 at 0x3f9e1c |
| 0x5b9d790 | 725/789 | 717/717 | 18 | 80 at 0x3fa5d0 |

Only four-byte PLT32 and GOTPCREL operands with addend -4 are excluded.
Both bodies are relocation-qualified. Every target destination is checked,
including relative GOT addends for allocation, allocation error and panic
in cleanup and the _Unwind_Resume import. Each comparison rejects an
instruction change, truncation, LSDA change and all 18 individual
destination mutations. [offline.log](offline.log) records the results.

The local value drops 0x51c2f60 and 0x51c7ce0, iterator drops 0x5255300
and 0x5252b60, and guards 0x51bbdf0 and 0x51bee50 also compare outside
compiler fields. The two same-layout cleanup paths for each row retain
their own edges to dying_next and the respective value drop. Shared
reserve 0x5963a10 and vector drop 0x5b11c50 compare too. No helper
receives additional credit.

Local dying_next misses both targets. The first is 958 versus 938 bytes,
the second has instruction differences at equal length. The verifier
separately checks the target bodies against [Wave 20](../RE-002-node115-wave20-mono-link/linked-code.bin)
at offsets 334704 and 325428. At 0x5b0a3c0 the local vector drop passes
the pair pointer and the target passes pair +8. Transitive callee closure,
CFI, final placement and whole-component identity remain open. No gate
change. Next compare the second caller's search and insertion paths.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) uses the locked
genesis probe to supply tikv-jemallocator and saves ThinLTO objects.
Only the build machinery and static analysis run. Initial generation
used --record then --register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-owned-tree-pairs
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/tree-pairs-a work/tree-pairs-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
for va in 4dcab10 4dcf140 5b94eb0 5b9d790 51c2f60 51c7ce0; do
    objdump -d -Mintel --start-address=0x$va --stop-address=$((0x$va+800)) artifacts/node/115/hl-node
done
```
