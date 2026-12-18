# RE-002 #3929 · REVM journal dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Unplaced compiler bodies

| Opcode | Table slot | FDE start | Raw agreement | Agreement outside RELA fields |
| --- | --- | --- | --- | --- |
| TLOAD | `0x649f180` | `0x4f04370` | 140/143 | 139/139 |
| SELFDESTRUCT | `0x649f698` | `0x4f02a00` | 538/565 | 537/537 |

Neither body matches in full. [Compiler bytes](bodies.bin) cover both
functions with eight zero relocation fields unchanged. Two of those
32 field bytes also happen to be zero in the target. The [comparison](records.json)
retains every difference and the actual RELA descriptions. The
[object record](local.json) retains symbol, section, library, object
and executable hashes. No target-derived operands enter the build.

The [checker](compare.py) identifies the five 256-entry instruction
tables using the [control reader](../RE-002-node115-tokio-revm-control-raw/compare.py)
and 64 distinct PUSH, DUP and SWAP handlers. Each has four native
source-position witnesses and matching ORIGIN, GASPRICE and CHAINID
handlers. Only the table at `0x649eea0` references the two complete
FDEs here. The other four have different handler lengths.

TLOAD references JournalTr::tload at +94. The native branch reaches
`0x545e800`, 518 bytes against the compiler's 636. SELFDESTRUCT
references JournalTr::selfdestruct at +184. The native branch reaches
`0x545e1a0`, 1624 bytes against the compiler's 2259. Three additional
pairs of references lead to source records and an overflow handler.
The source suffixes and coordinates agree independently with the compiler
objects in revm-context-interface 41.0.0.

| Source path under src/cfg | Line | Column | Native record |
| --- | --- | --- | --- |
| gas_params.rs | 405 | 9 | `0x649f710` |
| gas_params.rs | 424 | 13 | `0x649f828` |
| gas.rs | 167 | 9 | `0x649f728` |

The three indirect calls use slot `0x64df520` pointing to `0x1681da0`.
All helper, source, slot, other-table and whole-binary coverage remains open.

## Distinguishing host layouts

The [build](build.py) uses unmodified revm-interpreter and
revm-context 41.0.0 with the boxed EmptyDB comparison context from
the [previous packet](../RE-002-node115-tokio-revm-host-dispatch/).
The [additional probe](entry.rs) exports the offset of CfgEnv's
enable_amsterdam_eip8037 flag. It supplies no placement, offset or
padding. All five builds leave gas parameters at host offset `0x250`.

| revm-context feature choices besides std and serde | Journal | EIP-8037 | Literal differences in TLOAD / SELFDESTRUCT |
| --- | --- | --- | --- |
| optional_balance_check, optional_block_gas_limit, optional_no_base_fee | `0x270` | `0x265` | none / none |
| optional_eip3541, optional_eip3607, optional_eip7623 | `0x270` | `0x265` | none / none |
| optional_balance_check, optional_block_gas_limit | `0x268` | `0x264` | 76 / 135 and 316 |
| first set plus optional_eip3607 | `0x270` | `0x266` | none / 316 |
| memory_limit | `0x270` | `0x26a` | none / 316 |

The first two sets yield identical handler bytes under distinct symbols.
Only the first set supplies the compared compiler sections. The earlier
memory_limit probe reproduced the journal offset, but its flag offset
fails here. Actual feature selection, concrete host types and the private
Cargo graph remain unknown.

## Offline reproduction

Use rustc 1.95.0, a C linker driver, GNU ld and readelf, Python 3.11+,
pyelftools 0.33 and Capstone 5.0.7. Supply the Wave 6 release/deps
directory and revm-context archive from the
[host dispatch instructions](../RE-002-node115-tokio-revm-host-dispatch/README.md).
The [offline checks](offline.log) used two separate build roots with the
same prebuilt Wave 6 input libraries. [REVM](REVM-LICENSE-MIT) and
[Rust](RUST-LICENSE-MIT) retain their upstream licenses.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-journal-dispatch
b=$(mktemp -d "$PWD/work/revm-journal.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --deps "$d" --archive "$c/revm-context-41.0.0.crate" \
    --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) copies the relevant compiler objects
after ThinLTO and invokes the normal C driver. Neither binary is executed.
GNU ld with `-r` joins the copied objects to follow table and helper
symbols. The checker compares each body and RELA list from the original
compiler object and requires the same body in the table. Ordinary replay
verifies the controls and deterministic results. With identical input
artifacts, add `--strict-local` to compare.py for the local hashes too.
