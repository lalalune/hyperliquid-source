# RE-002-node115-i11364-pair-b · L1Map collect FDE extent

**#11364, RE-002 build provenance, exchange / staking / consensus.** Can the
registered 354-byte collect shape retain its code and emit the node's full
52-byte FDE without removing padding? Yes, for six starts and one compiled
shape. Changing the existing ThinLTO probe from 16 to 4 codegen units (CGUs)
produced that record in two clean builds.

- Target Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout began at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
  Validation base `fb4f397ddf1f5141c760ade4036d4f99407dc2b3` after a shared
  checkout update. Local origin/main `4777e4091375cc1917d6a0fa6e9704853f30d3d7`.
  No changes across these revisions to the probe, three selected registry
  shards, bulk ledger, padding positions, staking unwind packet or
  `tools/{unwind_compare_115,fde_extents}.py`. The checkout then moved to
  `c6a201f3d929ab621c6d81e0a853e1f9382fce58`. The exchange shard grew from
  531 to 532 rows. Its selected row was identical and the final replay
  still gave the same report. Offline scope excludes live PR checks.
- Source [RE-010 probe](../RE-010-i3919-exchange-begin-block-l1map-collect/probe/)
  uses the existing MIT Rust base and exch crates. [Bulk results](../RE-002-node115-unwind-comparison/results.tsv)
  report padding for harness 1238, symbol 11660, record `abb006aabe9d95f1`.
  [Padding positions](../RE-002-i11364-padding-positions/results.tsv) classify
  the six as rebuild-padded. None is among that packet's nine direct checks.
  [Staking replay](../RE-002-i11364-staking-unwind-115/results.tsv) retains
  both staking rows as bulk padding. No extrapolation from old issue totals.

## Reproduce

From the repository root on Linux x86-64. Rust and Cargo 1.95.0, LLVM 22.1.2,
Python 3.14.10, GNU objdump 2.47. Only the existing two local crates are
needed. Each invocation creates private scratch, Cargo home and target roots.
[build.sh](build.sh) uses the locked offline release profile, opt-level 3,
overflow checks, thin LTO, one job, save-temps and /usr/bin/true as linker.
Neither the captured binary nor the probe is executed.

```sh
set -eu
P=research/work-items/RE-002-node115-i11364-pair-b
W=work/i11364-pair-b
mkdir -p "$W"
sha256sum artifacts/node/115/hl-node
(cd "$P" && sha256sum -c MANIFEST.sha256)
for k in 1 2; do
    out=$(sh "$P/build.sh")
    python3 -B "$P/verify.py" "$out" > "$W/run$k.json"
    cmp "$P/records.json" "$W/run$k.json"
done
```

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) covers two builds per condition,
two identical reports, and 14 rejected mutations or substitutions. The
coordinator handles repository-wide checks separately.

Proof of change: Both rebuilds place the FDE last in an eight-byte-aligned
input .eh_frame section. The decoded record uses 49 bytes through its last
non-nop instruction, including the FDE prefix and augmentation. Three nops
reach the ordinary four-byte boundary. Only the 16-CGU placement needs four
more. The CIE, program and exception table agree after resolving pointers.

| CGUs | FDE ordinal | CIE offset | FDE offsets [start,end) | Four-byte rounded end | Trailing nops | Record ID |
|---:|---:|---:|---:|---:|---:|---|
| 16 | 3/3 | 64 | 96..152 | 148 | 7 | abb006aabe9d95f1 |
| 4 | 11/11 | 412 | 444..496 | 496 | 3 | e40d49855a007772 |

Runtime logs: [Raw records](records.json) include both complete input
.eh_frame sections, object and source hashes, exact symbols, raw text,
relocations, per-VA header entries, CIE, FDE, LSDA, prior placed differences
and negative results. Objects are regenerated in ignored scratch. Offsets
above are section-relative decimal. All addresses below are hex ELF VAs.

| Text [start,end) | Direct call site | FDE | LSDA | Raw equal text /354 |
|---|---|---|---|---:|
| 2cfb470..2cfb5d2 | 2af6ee4 | 1199388 | 278ba8 | 322 |
| 2cfc3e0..2cfc542 | 2be37dc | 1199558 | 278ca4 | 322 |
| 3bcb9a0..3bcbb02 | 42254aa | 1240b68 | 2f63ac | 326 |
| 3bcc440..3bcc5a2 | 44ade1e | 1240cd8 | 2f64dc | 326 |
| 4d55b50..4d55cb2 | 5a71e00 | 12f3020 | 375880 | 327 |
| 4d55e30..4d55f92 | 4dff081 | 12f3088 | 3758b8 | 327 |

## Implementation and comparison

[verify.py](verify.py) uses the repository ELF and unwind readers. It checks
each registry interval and target body digest, actual FDE range, header pair
and one direct xref disassembled from its caller's FDE start. The probe uses
an 80-byte iterator stand-in. Its 354 code bytes agree across the two builds.
Against the node, 0/6 raw bodies match, 6/6 match on all 322 literal bytes,
0/6 remain unmatched. The only text fields excluded are four bytes each
at +0x41, +0x69, +0xa7, +0xda, +0x10e, +0x15e (PLT32) and +0x121,
+0x156 (GOTPCREL), all addend -4. Call destinations in the report follow
ascending offset order and include the two GOT slots with RELATIVE values.
All six vectors differ. For example the first call goes to 0x235f5f0 and
0x237b1c0 in the two exchange copies. Registry source hashes are preserved
separately as some rows use other candidates.

Only the zPLR CIE personality reference at +19 and FDE fields at +4 (CIE
backlink), +8 (initial PC) and +17 (LSDA) are placed, with decimal offsets.
The CIE at 0x103d604 names slot 0x64efa28 resolving to 0x5cad7b0.
The 16-CGU record retains length word 52 versus 48 and four extra zeros.
The 4-CGU record matches 52/52 bytes at all six placements, with no length
rewrite or nop trimming. The 32-byte placed CIE matches. Each LSDA matches
26/26 raw bytes plus two following zeros. Four call-site entries include
cleanup offsets 313 and 298. Type encoding 0xff omits the type table and
all action indices are zero. Controls cover length, pointers, extent, CFI,
padding, type and landing-pad bytes, literal code and swapped destinations.

## Results and limitations

Exploratory builds also tried 1, 2 and 8 CGUs. The first lacked a separate
matching symbol, the second emitted a 1,151-byte function and the third
retained the padding. These trials are outside the two-condition proof.
A Cargo last-use database lock warning in exploration did not prevent
compilation. The logged runs use separate empty Cargo homes.

The unmarked final record is explained by its measured section offset.
The original input object, CGU count, iterator types and helper identities
remain unknown. The two builds establish a sufficient layout condition.
They do not establish final link order, whole-section identity, or new code
coverage. No registry change or gate requested. Next compare the distinct
Vec collect callees at 0x235f5f0 and 0x237b1c0 with their own producing objects.
