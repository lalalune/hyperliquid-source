# RE-002 #11364 elf-layout-data w3: unwind records of matched functions, from their own harnesses

- Component ID: per window, the owner of the function's current `.text` window (mostly `foundation` dependencies)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Each registered FDE and exception table is the record that rustc 1.95.0 emitted for a
  compiled function whose code equals a registered `.text` window outside relocation fields. Link-time fields are
  computed from addresses. Every registered byte equals the node.
- Scope included: `.eh_frame` FDEs and `.gcc_except_table` tables of functions whose `.text` window is registered
  with the FDE's extent and no non-relocation difference, and whose FDE no data window covered at planning time.
- Scope excluded: the CIEs, padding between tables, functions whose harness is not a buildable crate in its packet,
  and any whole-section or whole-ELF claim.

## Why this packet

[RE-002-node115-unwind-data-windows](../RE-002-node115-unwind-data-windows/README.md) registers unwind records only
for windows that [the unwind comparison](../RE-002-node115-unwind-comparison/README.md) bound. That comparison ran
before most of today's `.text` windows existed, and its extraction plan is used up (102,463 of its 104,487 windows
are registered). A census at `3ec973d625a` found 30,307 node FDEs (2,112,280 B) whose function has a matched
`.text` window but whose FDE was not registered data. About 600 of them have a code twin with a registered FDE, so
copying from twins is not the way forward. This packet rebuilds the harnesses behind those `.text` windows instead.

## Result (wave 1)

| | Records | Windows | Bytes | Filled link-field bytes |
|---|---:|---:|---:|---:|
| `.eh_frame` FDEs | 6,483 | 4,932 | 452,040 | see [summary.json](summary.json) |
| `.gcc_except_table` tables | 2,207 | 2,151 | 114,101 | 0 |
| `.eh_frame_hdr` entries of these FDEs | 6,483 | 5,010 | 51,864 | — |

These come from 176 harness builds. [hdr.py](hdr.py) runs the w2 method
([RE-002-i11364-elf-layout-data-w2-eh-frame-hdr](../RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/README.md)) unchanged.
It uses this packet's records as its only input and writes to its own shard
(`research/data-windows/elf-layout-data-w3-eh-frame-hdr.json`, files in [hdr/](hdr/)), so the w2 shard keeps its lines.
Each entry is computed from a registered raw-equal FDE window and a `.text` window start.

Left out at registration (`summary.json`, `left_out`): 59 FDEs and 1,060 tables whose bytes another packet had
already registered. When only the table is taken, the FDE is still registered here.

Catalogue on `0e878094080` with this packet (`make catalogue`): non-`.text` raw-equal 16,604,399 of 22,176,096 B
(74.88%). The delta of the three w3 shards is 618,005 B. Rerun `make catalogue` for the exact figure on a later main.

## Method

[extract.py](extract.py) `--plan` lists the open functions: node FDEs whose function's `.text` window is
relocation-qualified, has no non-relocation difference and has the FDE's extent, and whose FDE bytes meet no
registered data window. It groups them by the packet that registered the `.text` window. `--run` builds every crate of
those packets that has a `[package]` manifest and a `Cargo.lock`. It uses `compare.build` of the comparison:
`cargo +1.95.0 build --release --offline --locked`, `-C save-temps`, never linked or run. It then reads every ELF
object. A compiled function is taken for an open node function, from any packet, if:

1. its size is the function's size;
2. its code equals the node's code outside the relocation fields, and the linker relaxations are allowed ones
   (`unwind.same_code`, `Object.relaxed`);
3. at least `compare.WEAK` (8) code bytes lie outside relocation fields;
4. its unwind record equals the node's under `unwind.cause` (same CFA program, CIE content, personality and
   exception table).

The FDE, its CIE and its table are kept as they are in the object, with their relocations. The row format is RE-002's
extract.py, written to `work/unwind-data/w3-extract/` (ignored).

[register.py](register.py) uses the functions of RE-002's register.py unchanged, with this packet's paths:

| Field | Value | Address used |
| --- | --- | --- |
| CIE pointer (+4) | P − C | C: the node CIE whose bytes and personality equal the compiled CIE's |
| pc_begin (+8) | S − P | S: the start of the function's registered `.text` window |
| LSDA pointer (+17) | L − P | L: the table address the node FDE names |
| type entry | D − P | D: the DW.ref slot that the node's dynamic relocations bind to the compiled symbol |

The filled FDE and table must equal the node. The node's bytes are never copied: a wrong S, C or D gives other bytes.
L only repeats the node's address, and the table at L is compared on its own. Adjacent records with one section and
owner form one window. A record that meets a data window of another shard is left out, per section.
Later imports keep the committed records that still reproduce and add new extracted ones.

## Controls

`register.py --self-test` rebuilds compiled records from the committed files. Then it requires each of these to be
refused:
- a flipped CFA program byte;
- a flipped table byte;
- a record bound to another function;
- another node CIE;
- the function's `.text` window gone;
- that window one byte longer;
- a type entry bound to the next DW.ref slot, when a committed table has type entries (none in wave 1).

`hdr.py --self-test` runs the seven w2 controls on these entries.

The uncorrupted records are accepted. `register.py --check` recomputes every committed record against the node. It
also checks the shards, the pins and the absence of overlap with other shards. Two imports from the same extract
snapshot, the first without committed records and the second over them, gave identical files
([offline.log](offline.log)).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds
python3 $p/extract.py --plan                 # work/unwind-data/w3-plan.tsv
JOBS=8 python3 $p/extract.py --run --limit 6600
python3 $p/register.py                       # import
python3 $p/register.py --check
python3 $p/register.py --self-test
python3 $p/hdr.py && python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 -m unittest tests.test_elf_layout_data_w3_unwind_rebuilds -v
python3 tools/byte_window_overlaps.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Next

The sweep keeps running in plan order. 1,464 of the 5,136 packets have crates. Each new wave re-runs register.py and
hdr.py. Open functions whose packet has no crate need the harness of the packet that the `.text` window
reused, for example the source windows of RE-001-node115-exact-copy-registration. Builds with other codegen-unit
counts (the comparison's `@N` variants) are not tried yet.
