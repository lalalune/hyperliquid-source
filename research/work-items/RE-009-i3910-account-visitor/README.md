# RE-009 #3910 · Persisted DbAccountInfo at 0x3262b90

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree acdb4330a9. Can a derived Rust account reader reproduce
the table decoder, its field aliases and its sequence fallback?

## Evidence

Addresses are ELF VAs, ends exclusive. In the [account checkpoint scan](../RE-009-node115-checkpoint-hash-batches/README.md)
the call at 0x3d4af52 enters 0x3d48330. The wrapper sets depth 32 and
calls 0x3262b90 at 0x3d4837b. The [admission analysis](../RE-001-node115-account-decoder-admission/README.md)
identified aliases b/balance, n/nonce and c/code_hash, duplicate rejection
and short array defaults. The compiled visitor now supplies a simultaneous
test of those decisions against the full instruction stream. The wrapper
already has EVM credit. This packet counts only three previously uncovered
FDEs on the persisted account path.

| Interval | FDE | Raw equal | Equal outside RELA | Fields | Same-length FDE starts |
|---|---|---:|---:|---:|---:|
| 0x3262b90..0x32642c1 | 0x11d9664 | 5655/5937 | 5645/5645 | 73 | 1 |
| 0x2f96fe0..0x2f970c6 | 0xda98b0 | 226/230 | 226/226 | 1 | 140 |
| 0x2f92360..0x2f9251b | 0xda95ac | 424/443 | 423/423 | 5 | 66 |

The two field visitor calls at 0x32631ee and 0x32633b9 share one
compiler symbol. The sequence visitor call is at 0x3263aa6. Six error
helper LEAs provide separate type evidence. Three select 0x646bdd0
with RELATIVE slot +24 to 0x38dba40, which loads "struct DbAccountInfo"
at 0x7a030f. Three select 0x646c8b0 with the same slot to 0x38db680,
which loads "field identifier" at 0x454c20. Both 32-byte tables agree
with the object before relocation. Each object ABS64 points to a formatter
whose body matches outside its literal PC32 and whose literal agrees.
The name is inferred from this chain. Renaming the trial Account struct
to DbAccountInfo kept all three body lengths and fixed the type label.

## Implementation and comparison

[account.rs](account.rs) derives Deserialize with a U256 balance, u64 nonce
and B256 code hash defaulting to KECCAK_EMPTY. A single binary probe
produced 5928 bytes at 8 codegen units, with four direct numeric calls and
no mode argument at the skip call. Building the reader in an rlib and
retaining a separate sequence skip instantiation preserves the GOT calls
and the mode argument. This is a build hypothesis. The skip function
serves to retain the second use of IgnoredAny. No corresponding storage
entry point is claimed.

[The replay](census.py) follows object symbols from read_account, checks
STT_FUNC against the entire section, and verifies FDE start, length,
CFI, CIE and the 80-byte LSDA at 0x2a73f0 including the personality slot.
Neither smaller function has an LSDA. Only four-byte PC32, PLT32 and
GOTPCREL fields from actual RELA records are masked. The object bytes
in [bodies.bin](bodies.bin) retain zeros in those fields. Explicit ELF
destination hypotheses from disassembly reproduce every displacement
using S + A − P. This conditional replay cannot establish independent
linker placement. Same-symbol bindings must agree. The three comparisons
reject a flipped opcode, shifted start, short body and each shifted binding.
The replay also flips one bit in each of five temporary object copies.
Changes to the first opcode, the +0x65f call operand, the first switch
addend, LSDA byte 5 and the b key fail at their respective guards.
Each mask selects one start among the same-length indexed FDEs.

The main switch section has five bases at offsets 0, 900, 972, 1872
and 1908 from 0x6ffd00. Its 481 PC32 records and the nine at 0x654650
reproduce all 1960 table bytes and land on decoded instruction boundaries.
Shifting either table by one entry fails. The code hash constant, duplicate
field labels and format, and EOF descriptor including its pointed message
agree. Five panic locations have matching line and column but different
source paths and lengths. The target uses vendored rmp-serde and serde_core.
[census.json](census.json) records the relocations, table addends,
target path hashes, raw CFI, caller bytes, helper hashes and comparisons.
The replay verifies seven GOT slots and checks previously registered
targets. It re-compares 0x43c59d0, 0x31d5e50, 0x3244cc0, 0x3350c00,
0x34a3440 and 0x3151e90 from this build without additional credit.
Seven cold functions also reproduce outside RELA. These are the six
visitor error paths named in the vtable records and 0x3046740. Each of
the six caller symbols selects the expected object table and formatter.
The main rmp-serde dispatcher is classified conservatively as a dependency.
The two derived visitors implement the persisted schema.

## Reproduce

From repository root on Linux x86-64 with the offline Cargo cache,
rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU nm 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33, use two unused output directories.

```sh
p=research/work-items/RE-009-i3910-account-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in c d; do
    bash "$p/build.sh" "work/ac27$i"
    python3 -B "$p/census.py" "work/ac27$i" >"work/ac27$i.log"
    cmp "$p/offline.log" "work/ac27$i.log"
done
```

[build.sh](build.sh) uses the existing locked db-table-delete probe for
dependency rlibs, including serde 1.0.230 and rmp-serde 1.3.0. Its RocksDB
bindings and unresolved-symbol link option apply to dependency preparation.
The account probe links separately with ThinLTO, overflow checks and 16
codegen units. [NOTICES](NOTICES) retains upstream notices. Only object
files are inspected. No node, visor or probe executable runs.
Both builds reproduce the same [comparison log](offline.log). To recreate
outputs use `python3 -B "$p/census.py" work/ac27c --write`. On an
unregistered tree use the same command with `--register` in place of
`--write`, then `make catalogue`.

## Remaining gaps

None of these three unplaced functions is raw equal. Prior helper registry
entries establish target identities only. For example the local error drop
has 235 bytes against 56 at 0x30273d0. Numeric helpers at 0x3463170
and 0x348e980 give 718 vs 715 and 780 vs 798 bytes. At 0x3482f30 the
705-byte body first differs outside RELA at +617. All four candidates
remain in the comparison record. The exact fork, other dependency
bodies, final link, runtime compatibility and complete storage denominator
remain open. No gate change. Next compare the 0x3d4acf0 scan with a
cross-crate grow call and separate error cleanup.
