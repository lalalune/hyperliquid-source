# RE-012 #3921 · Fresh userRole selection across overlapping indexes

Component info-api, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22ab735b520da926c0c975091183863ec088e6a2. MIT. Static offline work only.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and Rust 1.95.0. The script builds the locked local crate in both
profiles and runs only independent Rust on synthetic data.

```sh
d=research/work-items/RE-012-i11361-user-role/info-api-fresh-selection
python3 -B "$d/replay.py" | cmp - "$d/offline.log"
cargo +1.95.0 test --manifest-path src/info-api/Cargo.toml --locked --offline
```

## Evidence

Change types: non-ui
Test results: 196 crate tests passed. Both probe profiles matched all 352 cases.
Runtime logs: offline.log records tool versions, hashes, ELF virtual addresses,
the complete selector disassembly and per-case target bytes. No target execution.
Proof of change: the base info-api snapshot served preselected replies. The
earlier compact ust experiment RE-012-node115-i11361-a held higher maps empty.
src/info-api/src/lib.rs now exports src/info-api/src/user_role.rs to resolve
a fresh role from borrowed state operations, including simultaneous hits.

Two calls inside 0x2a55500 reach the 742-byte FDE 0x2b7cdb0..0x2b7d096.
Agent lookup at +0x46f0 returns a mapped owner (tag 2), then on miss
vault membership at +0x1588 wins (3), then reverse sub-account at
+0x4810 supplies its master (4), then ust at +0x14d8 yields 1 or 0.
Names follow the parent and agent packets. The common store at 0x2b7cdfc
only writes the tag. Unit results leave 20 seeded bytes untouched.
The query order follows the branches. The Rust probe checks which
indexes were consulted using decimal digits 1 through 4.

## Implementation and comparison

The repository static interpreter follows decoded instructions including
both singleton helpers with a modeled libc memcmp through 0x64dfb50.
Rows in offline.log give presence mask, alternate key choice, reached
indexes and defined output hex. For each mask, clear bits select a singleton
differing at byte 0..19, an identical singleton (20), or empty (21).
No output masks. The first agent tag mutant triggered the untouched-tail
assertion because the payload was already written. The retained controls
instead change the owner displacement, vault tag, master displacement and
ust suffix displacement. Each changes the compared output.

## Results and limitations

This models valid operations on one consistent state view. No new storage
adapter or changes to HTTP routing. No indexed or tree layout comparison,
panic path, compiled text, relocation closure, registration or gate claim.
Next compare cached and fresh roles through the actual JSON writer.

Repository checks on 22ab735b52 plus the Rust changes passed make verify
(16,950 manifests), then make catalogue-check exited 2 with
"Stale catalogue: research/catalogue/byte-coverage.json; run make catalogue".
Neither source path occurs in research/byte-windows.json. No registry,
generated catalogue or shared files changed. Flagged for combined-tree review.
