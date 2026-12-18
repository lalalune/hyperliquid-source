# RE-009 #3910 · Three checkpoint prefix scans

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on 57c27c2e0e, checked through 44826d7254. Can one generic scan
reproduce the Es, Ea and Ec loops including the two batch boundaries,
decode rejection and exceptional cleanup?

## Evidence

ELF virtual addresses with exclusive ends. Each [constructor](../RE-009-i3923-abci-checkpoint-constructors/README.md)
loads 1,000,000 into edx eleven bytes before the recorded call.
The three targets have distinct FDEs and distinct compiler bodies.

| Table | Call | Scan | FDE | Raw equal | Equal outside RELA | Fields |
|---|---|---|---|---:|---:|---:|
| Es | 0x3c282bf | 0x3d4a640..0x3d4ace4 | 0x125b41c | 1571/1700 | 1564/1564 | 34 |
| Ea | 0x3c27fdf | 0x3d4acf0..0x3d4b40c | 0x125b478 | 1695/1820 | 1688/1688 | 33 |
| Ec | 0x3c2859f | 0x3d4b410..0x3d4bb8e | 0x125b4d4 | 1755/1918 | 1746/1746 | 43 |

| Row bytes | Decode | Full and tail calls | Fold | LSDA and bytes |
|---:|---|---|---|---|
| 88 | 0x3d48180 | 0x3d4a9dd, 0x3d4ab1f | 0x3d4c090 | 0x3050b0, 64 |
| 96 | 0x3d48330 | 0x3d4b0fd, 0x3d4b23f | 0x3d4be10 | 0x3050f0, 76 |
| 40 | 0x3d484f0 | 0x3d4b72c, 0x3d4b8e7 | 0x3d4bb90 | 0x30513c, 124 |

The scan seeks the prefix and ends on exhaustion, missing key or prefix
exit. Bad suffix widths (expected 52, 20 and 32), absent values and
failed decodes skip the row. No terminal status call occurs. Each
successful push compares the new length against the threshold. A full
batch merges and clears immediately. Only a nonempty remainder takes the
second call. The two u64 counters saturate on carry. The two loops per
scan byte-swap 16-bit lanes around wrapping packed addition. For example
the Ea paddw sites are 0x3d4b1c6 and 0x3d4b306.

[The record](census.json) includes all branch endpoints and LSDA regions
(start, length, landing, action, landing after one jump, call offsets).
Es full and tail land at +0x655 and +0x657, both jumping to +0x659.
Ea lands at +0x6c9 and +0x6cb, joining at +0x6cd. Ec lands at +0x693
and +0x6b5 and has additional releases of reference-counted code. At
0x3d4ba32 r12 loads slot 0x64e4fa8 for the calls at 0x3d4ba5b and
0x3d4bb55. The slot resolves to 0x5bde820. The call through [rax] on
each dynamic error path remains dependent on runtime data.

## Implementation and comparison

[main.rs](main.rs) and [rows.rs](rows.rs) adapt the MIT
[slot model](../RE-009-i3910-slot-checkpoint/README.md),
[account reader](../RE-009-i3910-account-visitor/README.md) and
[checked code reader](../RE-009-i3910-contract-decoder/README.md).
The row crate shares the Vec specialization. Separate one-byte buffer
types for tags three and four and dropping the error before conversion
to Option reproduce the tag branches. Their types are hypotheses.
On Ea the concrete Digest scan gave 1818 bytes with different register
reuse and a shared landing pad. Parameterizing both scan and batch over
the accumulator and consuming it before invoking the fold recovered
1820. Computing the fold first restored the 1818-byte failure. The prior
Es probe gave 1698. This does not recover the original source spelling.

[The comparator](census.py) checks the constructor edges, STT_FUNC
sections, target and object FDEs and all instructions. CIE 0x103d604
matches after resolving its personality slot to 0x5cad7b0. CFI agrees
allowing four trailing DW_CFA_nop bytes in the Ea and Ec objects.
All 264 exception table bytes agree. Only real four-byte PC32, PLT32
and GOTPCREL fields with addend -4 are excluded. It binds compiler
roles to explicit target layout hypotheses, follows GOT slots, checks
prior peer hashes and evaluates S+A-P. Each shifted operand, every
single low-bit byte flip, truncation, entry shift and LSDA shift must fail.
Location 0x64938a8 agrees on db_iterator.rs 109:51 with a different path
and length. Layout replay is conditional. Growth targets have shared
specializations and a matching child alone cannot select the GOT slot.

[bodies.bin](bodies.bin) contains unplaced compiler bytes. In total
5021/5438 raw and 4998/4998 outside 110 fields. Three relocation-qualified
windows, zero raw-equal. Each local decoder and iterator drop matches
outside its fields. The Ec vector release at 0x3d54650 also matches.
These helpers already have windows. No twin or helper credit here.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Cargo +1.95.0, libclang, GNU nm 2.42, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and cached locked dependencies.
[build.sh](build.sh) uses the checkpoint-hash lock for Rayon and ABCI
and db-table-delete for RocksDB 0.21.0 bindings, REVM and serde.
Release opt-level 3, overflow checks, 16 CGUs for rows, eight and
ThinLTO for each scanner. The DB link permits unresolved externals.
The probes and captured binaries never execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-scans
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/ck28$i >work/ck28$i.log 2>&1
    python3 -B "$p/census.py" work/ck28$i >work/replay28$i.log
    cmp "$p/offline.log" work/replay28$i.log
done
cargo +1.95.0 test -j4 --offline --locked --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --target-dir work/fixtures26 --lib
```

Both builds reproduced [offline.log](offline.log). Initial recording
used --write. Registration used --register followed by make catalogue.
The eight fixture tests exercise the separate offline reconstruction.

## Remaining gaps

The Es and Ea batch helpers are 240 versus 639 bytes, Ec 586 versus
639. Ea ReadOptions cleanup gives 58 versus 93. Full unaligned candidates
are retained. The error payloads, helper graph, native link, complete
storage denominator and integrated identity remain open. No gate change.
Next isolate why the generic batch merge loses the two incoming copies
seen in the [fold comparison](../RE-009-i3910-checkpoint-rows/README.md).
