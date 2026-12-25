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

## Result (waves 1 to 7)

| | Records | Windows | Bytes | Filled link-field bytes |
|---|---:|---:|---:|---:|
| `.eh_frame` FDEs | 12,200 | 9,534 | 850,632 | 122,812 |
| `.gcc_except_table` tables | 5,017 | 4,918 | 251,175 | 0 |
| `.eh_frame_hdr` entries, wave 1 ([hdr/](hdr/)) | 6,483 | 5,010 | 51,864 | — |
| `.eh_frame_hdr` entries, wave 2 ([hdr-w2/](hdr-w2/)) | 3,427 | 2,928 | 27,416 | — |
| `.eh_frame_hdr` entries, wave 3 ([hdr-w3/](hdr-w3/)) | 464 | 400 | 3,712 | — |
| `.eh_frame_hdr` entries, wave 4 ([hdr-w4/](hdr-w4/)) | 310 | 224 | 2,480 | — |
| `.eh_frame_hdr` entries, wave 5 ([hdr-w5/](hdr-w5/)) | 225 | 209 | 1,800 | — |
| `.eh_frame_hdr` entries, wave 6 ([hdr-w6/](hdr-w6/)) | 1,024 | 656 | 8,192 | — |
| `.eh_frame_hdr` entries, wave 7 ([hdr-w7/](hdr-w7/)) | 267 | 219 | 2,136 | — |

Wave 1 came from 176 harness builds and wave 2 from 740 (all crates of the plan, default profile). Six wave 1 FDEs
left again in wave 2 because another packet registered their bytes in the meantime. Their hdr entries stay in
wave 1, because the FDE is still a registered raw-equal window. Wave 3 (981 builds) adds Cargo `[workspace]` roots
to `crates()` and 25 builds of `--variants`. Most of its finds had already been registered by
[RE-002-i11364-elf-layout-data-w4-workspace-unwinds](../RE-002-i11364-elf-layout-data-w4-workspace-unwinds/README.md),
which built the same workspace harnesses. Wave 3 keeps the 464 FDEs and 197 tables that no shard had.

Wave 4 (2026-12-25, 75 builds) covers the functions whose `.text` window a relocation-replacement packet
(for example RE-001-i3906-foundation-relocations-wave5, which has `placed.bin` and no crate) upgraded after waves 1 to 3 ran.
At plan time 685 such open functions had a packet with crates in their window's `prior_candidate` chain. The
[chains.py](chains.py) builds those packets' crates with the unchanged `Matcher` and `compare.build`, in order of open FDE bytes, and
matches against every open function. Wave 4 adds 310 FDEs (21,792 B), 148 tables (7,887 B) and 310 hdr entries
(2,480 B): 32,159 B in all. Wave 5 is the rest of the same `chains.py --run` (all 467 crates of the plan, 403 kept
build outputs). It adds 225 FDEs (15,856 B), 138 tables (7,240 B) and 225 hdr entries (1,800 B): 24,896 B.

Wave 6 (2026-12-25, base `54f6e6eca8c`) covers packets that compile with their own scripts and have no crate
(`verify.py`, `consolidate.py` and similar call `rustc +1.95.0` directly with packet flags). Neither `crates()` nor
w6's `build.sh` replay reaches them. At plan time 9,594 matched functions still had open FDEs ([capture/plan.py](capture/plan.py)).
[capture/drive.py](capture/drive.py) runs each packet's own compile commands (its `offline.log` `$ python3` lines, or its
scripts that call rustc or cargo), in order of the open functions that reach the packet at the end of their
`prior_candidate` chain. PATH and `RUSTC_WRAPPER` point at [capture/rustc](capture/rustc). It runs the real rustc 1.95.0
with the packet's arguments plus `-C save-temps`, which keeps the temporary objects without changing code generation,
and copies the relocatable objects. [capture/match.py](capture/match.py) gives them to the unchanged `Matcher` (same size, code
equal outside relocation fields, unwind record equal). The 154 packets with the most open functions gave 46 kept
outputs and 1,055 bound functions. Wave 6 adds 1,024 FDEs (74,068 B), 593 tables (22,932 B) and 1,024 hdr entries
(8,192 B): 105,192 B. 29 FDEs and 25 tables were left out because another shard already had their bytes. The packet
exact-copy registration (RE-001-node115-exact-copy-registration) is skipped: it searches for copies and compiles nothing.

Wave 7 (2026-12-25) continues the same `capture/drive.py` run over the next packets of the plan (115 kept outputs in
all). [capture/match.py](capture/match.py) now skips a truncated or foreign `.o` left by a failed packet build
instead of stopping. The first import (base `e4beda3325d`) found 463 FDEs, 278 tables and 463 hdr entries. Before
the push, main had gained the `sweep-unwind-*` and `verify-unwind-*` shards of other slots, which already held part of
those bytes. An import with an empty `W3_EXTRACT` re-checked every committed record against the node and left out the
ones that overlapped another shard. Records of waves 1 to 6 that the new shards also hold were dropped too, so
later records moved in `fde.bin`/`lsda.bin`. Against the previous main, wave 7 adds 19,656 B of
`.eh_frame`, 7,344 B of `.gcc_except_table` and 2,144 B of `.eh_frame_hdr`
(29,144 B net). After the merge, one wave 7 FDE (76 B) and its hdr entry (8 B) overlapped
`elf-layout-data-w6`, which landed first. A second empty import left them out, which leaves wave 7 at 29,060 B net.

[hdr.py](hdr.py) runs the w2 method
([RE-002-i11364-elf-layout-data-w2-eh-frame-hdr](../RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/README.md)) unchanged.
It uses this packet's records as its only input and writes one folder and shard per wave
(`research/data-windows/elf-layout-data-w3-eh-frame-hdr.json`, `...-hdr-w2.json`), so published shards keep their lines.
Each entry is computed from a registered raw-equal FDE window and a `.text` window start.

Left out at registration (`summary.json`, `left_out`): 3,354 FDEs and 3,077 tables whose bytes another packet had
already registered, most of them by w4. When only the table is taken, the FDE is still registered here.

Catalogue on `bb37717f3d9` with waves 1 to 3 (`make catalogue`): non-`.text` raw-equal 17,036,045 of 22,176,096 B
(76.82%); whole-ELF raw-equal 90,618,975 of 105,896,032 B (85.57%). The w3 shards hold 1,008,100 B. Wave 3 adds
43,559 B. Rerun `make catalogue` for the exact figure on a later main.

## Method

[extract.py](extract.py) `--plan` lists the open functions: node FDEs whose function's `.text` window is
relocation-qualified, has no non-relocation difference and has the FDE's extent, and whose FDE bytes meet no
registered data window. It groups them by the packet that registered the `.text` window. `--run` builds every crate of
those packets that has a `Cargo.lock` and a manifest with `[package]` or `[workspace]`. It uses `compare.build` of the comparison:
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
Later imports keep the committed records that still reproduce, in their committed order and at their offsets in
`fde.bin` and `lsda.bin`, and append the new extracted ones by address. A new wave therefore adds shard lines and
does not move published ones (the pre-push guard refuses mass line deletions).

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
JOBS=8 python3 $p/extract.py --variants --limit 25000
python3 $p/register.py                       # import
python3 $p/register.py --check
python3 $p/register.py --self-test
python3 $p/hdr.py && python3 $p/hdr.py --check && python3 $p/hdr.py --self-test
python3 -m unittest tests.test_elf_layout_data_w3_unwind_rebuilds -v
python3 tools/byte_window_overlaps.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Next

After wave 2, 20,139 open functions (1,408,928 FDE bytes) were left in 4,265 packets. With workspace roots, 1,408 of
those packets have crates, and w4 and wave 3 have now built them. `extract.py --variants` builds the profiles that the rematch packets' `sweep.tsv` files list (codegen units N
as `X@N`), then every planned crate with the rematch profile (`X@16`). Each new wave re-runs register.py and hdr.py
after adding the wave to `hdr.py`'s `WAVES`. Open functions whose packet has no crate need the harness of the packet that the `.text` window
reused, for example the source windows of RE-001-node115-exact-copy-registration. 
