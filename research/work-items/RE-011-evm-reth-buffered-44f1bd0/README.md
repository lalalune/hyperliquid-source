# RE-011 #3918 | Buffered transaction envelope at 0x44f1bd0

Component evm. Linux x86-64 node #115 artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 456c5f3bac. Does the signed Vec writer called from the transaction
collector match the MIT Rust model in RE-011-i3918-evm-vec-envelope-2336410?

## Evidence

All addresses are ELF VAs. An E8 scan finds callers 0x419360b (the
buffered arm of 0x41933b0) and 0x41b96bc. In the full .eh_frame range
[0x44f1bd0,0x44f2232) the writer +27 flag selects a two-entry map or
two-element array. Named output includes signature and transaction.
The call at 0x44f1c77 sends the signature at +0xe0 to 0x3d42d10.
Both paths reference the same table at 0x7d0254 via LEAs at 0x44f1cde
and 0x44f1cf5. Each arm emits a one-entry map, a fixstr variant key
and a payload at +16. Twenty reserve calls go to 0x43bd910.

| Tag | Key | Label | Call | Destination | Trial bytes / FDE bytes |
|---:|---|---|---|---|---:|
| 0 | Legacy | 0x44f1d05 | 0x44f1d68 | 0x44ecc50 | 1153 / 1142 |
| 1 | Eip2930 | 0x44f1edc | 0x44f1f40 | 0x44edc30 | 993 / 982 |
| 2 | Eip1559 | 0x44f1df4 | 0x44f1e58 | 0x44ed5b0 | 962 / 1014 |
| 3 | Eip4844 | 0x44f1e68 | 0x44f1ecc | 0x44ee010 | 1017 / 1075 |
| 4 | Eip7702 | 0x44f1d7c | 0x44f1de0 | 0x44ee730 | 986 / 1045 |

The two price payload trials use RE-011-i3918-evm-vec-price-2331e60.
The three dynamic fee trials use RE-011-i3918-evm-vec-dynamic-23326f0.
All five fail extent comparison. offline.log records their object hashes.
The companion RE-011-evm-reth-fees-44ecc50 resolves the five payloads.

## Implementation and comparison

Two independent object builds from the existing envelope tx.rs
give one relocation-qualified match, zero raw-equal. 1,522/1,634 bytes
agree raw, all 1,522 outside the 26 PLT32 calls and two PC32 LEAs
(width four, addend -4) agree. bodies.bin contains the unmodified
STT_FUNC. The same object also qualifies at 0x2336410. The two FDEs
are disjoint, and their table and helper destinations differ. This
packet cross-checks node115-dcopy-44f1bd0 on 34876bfa58 and adds no window. The two unequal unplaced data references
are resolved by checking all five PC32 table entries against the signed
target displacements. The 76-byte FDE agrees outside the CIE and initial
PC fields. Neither side has an LSDA. census.json records both frames,
helper extents, symbols, table labels, sites and source hash.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools 0.33, repository root.
The imported build function runs rustc +1.95.0 --edition=2021
--crate-type=bin --emit=obj -O -Ccodegen-units=1 tx.rs. No captured
execution. The existing Rust tests cover capacities, both key modes,
all variants and injected sink failures.

```sh
D=research/work-items/RE-011-evm-reth-buffered-44f1bd0
H=research/work-items/RE-011-i3918-evm-vec-envelope-2336410
objdump -d -Mintel --start-address=0x44f1bd0 --stop-address=0x44f2232 artifacts/node/115/hl-node
cargo +1.95.0 test -j5 --offline --locked --manifest-path "$H/Cargo.toml" --target-dir work/vec8-tests
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Changing the header count or signature key fails the text check.
Swapping 2930 and 1559 callbacks fails the binding check even when
the masked comparison passes. Use --write
to regenerate. The trace sink leaves helper semantics, invalid tags,
exact field types, CIE and final linkage open. No identity or other
gate change. Next inspect the shared 11-byte size difference in the
two price payloads.
