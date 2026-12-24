# RE-002 #11364 · `.eh_frame` data windows from rebuilt unwind records

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Input**: the equal records of [the unwind comparison](../RE-002-node115-unwind-comparison/README.md). Each one
  was compiled again, and its record bytes were taken from the object.
- **Registered**: data windows over `.eh_frame` in [unwind-eh-frame.json](../../data-windows/unwind-eh-frame.json).
  The exception tables are extracted and checked, but not registered yet (see [Next](#next)).
- **Static only**: the node is parsed. The harness crates are compiled, never linked or run.

## Result

| | Records | Windows | Bytes | Filled link-field bytes | Compiled bytes |
|---|---:|---:|---:|---:|---:|
| `.eh_frame`, registered | 102,463 | 26,241 | 5,465,900 | 954,552 | 4,511,348 |
| `.gcc_except_table`, checked, not registered | 33,712 | (25,254) | 1,403,427 | 8 | 1,403,419 |

From the 234 of 502 harness builds extracted so far. 27 records are left out after extraction because another packet registered their bytes.

[summary.json](summary.json) has these numbers, per section and per owner. [records.tsv](records.tsv) has one line per record:
its address, size, function, owner, and every filled field with its referent and its value in the object.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts every filled
byte as an equal non-relocation byte. In `.eh_frame` these are 954,552 bytes of 5,465,900.

## Linux rebuilds and registry growth

All crate, file and RocksDB records were extracted from builds on the Linux x86-64 box. Many of them had first been
compared on the arm64 Mac. A window counts only if the Linux build gives its record again; windows that no Linux build
gave again are not registered. Of the windows assigned to the harnesses built so far, 299 are left out this way:
- alt-action-serializers: 138 of 5,152;
- the jemalloc probe: 44 of 598;
- 72 whose builds failed and are tried again:
  - 45 for the two direct-action-decoder harnesses, whose lock files need an update that `--locked` refuses;
  - 21 for the EVM core writer decoders, whose build found no Cargo.toml in the sparse checkout;
  - 6 for two kept builds with other unit counts (`@1`, `@3 apart=int`), which `extract.py` builds since this batch;
- alt-l1map-rmp-visitors: 13;
- precompile-map-27fb8e0: 8;
- 24 spread over 15 other harnesses.

27 more records are left out because another packet already registered their bytes (`summary.json`, `left_out`).
That packet's window keeps them, so the registry does not count them twice.

The sysroot records were read from the x86-64 Linux rlibs of rustc 1.95.0. These rlibs are byte-identical on the two
hosts; all 27 SHA-256 values were compared.

Registry growth for the first batch (15,431 windows), measured in the full tree on the box at `3c365f29c4`, which had 15,431 windows. That was
before a rebase onto a later main. Main then changed the owners of some `.text` windows, so four window boundaries
became merges:

| | Before | After |
|---|---:|---:|
| Windows | 164,151 | 179,582 (+9.4%) |
| Registry files | 196.6 MB | 207.6 MB (+5.6%) |
| `make verify` | 131.6 s | 107.1 s |

At `3c365f29c4`, `load_coverage` and `tools/catalogue.py --check` stopped with "Comparison evidence must be hash-pinned". The cause is nine code windows of RE-012-node115-profiled-locks-02, which are not part of this packet; current main pins them. The checks of the rebased commit are in [offline.log](offline.log): the packet test, `register.py --check`, the manifest, and `load_coverage` on a scratch root that holds only this shard. The last one gives 23,246 windows, all raw-equal. `make verify` runs in the full tree after each landing.

## Method

[extract.py](extract.py) rebuilds the harness that gave each equal record. That is a crate, a single source file, a
sysroot rlib, or a crate with the 16-unit profile of the rematch run. It reads every ELF object of the build, as the
comparison did. A compiled function counts for a window only if all of these hold:
- its record has the window's hash,
- its size is the window's,
- its code is equal outside relocation fields, including the linker relaxations the comparison allows.

Symbol names are not used, because they hash the path of the checkout. For each such function the script keeps the
FDE, its CIE and its exception table, with the relocations inside them, as they are in the object.

[register.py](register.py) takes those records for every function whose registered `.text` window still has the
same extent. It leaves out the 302 records that differ only in padding, the records whose call-site ranges differ. There were 13; since d55d4dbcdf, 3 remain, and the ten that were settled have no Linux extraction yet, and the
1,351 functions with fewer than 8 code bytes outside relocation fields, as the comparison does. The FDE keeps its
compiled bytes. Its link-time fields are computed from addresses and from the field's own place P in the node. All of
them are PC-relative `sdata4`:

| Field | Value | Address used |
| --- | --- | --- |
| CIE pointer (+4) | P − C | C: the node CIE whose bytes and personality equal the compiled CIE's |
| pc_begin (+8) | S − P | S: the start of the function's registered `.text` window |
| LSDA pointer (+17) | L − P | L: the function's exception table in the node |

Their bytes in the node are never copied. A wrong S or C gives a different field, and the window does not compare
equal. In the object the CIE pointer holds the distance to the object's own CIE, and the two relocated fields are zero.

L is read from the node's FDE, so the LSDA pointer only repeats the node. It is accepted only if the compiled table
equals the node's table at L, byte for byte, with each type entry computed as D − P from the DW.ref slot D that the
node's dynamic relocations name for the compiled entry's symbol. 4,381 of the 33,712 checked tables have contents
that occur nowhere else in `.gcc_except_table`.

Adjacent FDEs form one window when their functions have the same owner, that is the component and dependency of
the `.text` window. The registered bytes are in [fde.bin](fde.bin), in window order. Each window is attributed to that
owner.

**Owners may lag.** A window's owner is a copy of the `.text` owner taken at registration. Other packets move `.text` windows between owners, so the copy can go stale. `register.py --check` and the test report how many records have a stale owner and pass. Each new batch refreshes the owners with `register.py --refresh-owners`. The check fails on any change to a window's bytes, extent, filled fields or link-byte accounting. It also fails when a function's `.text` window is gone or has another extent, because the unwind claim no longer holds then.

`.eh_frame_hdr` is not registered. It holds only addresses: the start of each function and of its FDE, sorted. The
comparison derives all 1,082,516 bytes from the node's own FDEs. Most of those addresses belong to functions that
nobody has rebuilt, so the section says nothing about rebuilt content.

## Controls

[The test](../../../tests/test_unwind_data_windows_115.py) recomputes every filled field from the committed files and the
registry, then checks the following:
- The shards and the summary reproduce.
- Only equal, identifying records are used.
- A function bound one byte off, another CIE or another table address no longer gives the node's FDE.
- The compiled record without filled fields is not the node's.
- A type entry with another slot, or a table at another address, no longer gives the node's table.
- Another owner for a function is reported as stale and passes, and `--refresh-owners` takes it.
- A function window that is gone or one byte longer fails, and so does one flipped byte in `fde.bin`.

`register.py --check` does the same without the test runner.

## Next

1. **Exception tables.** The tables are extracted and checked here, in [lsda.bin](lsda.bin) and records.tsv, but have no
   windows. They are 34,581 tables of 1,438,360 bytes if every eligible record is rebuilt. Alignment gaps of 1–3 bytes
   separate them, so one window per run of adjacent tables with one owner gives 26,099 windows.

   Measured at `f07bae8005`:
   - The registry has 164,369 windows in 196.7 MB.
   - `research/catalogue/byte-coverage.json` is 104.3 MB, about 600 B per data window.
   - `docs/PROGRESS.md` is 42.6 MB with 149,477 lines, one per window.

   Every eligible FDE adds about 26,851 windows: +16% windows, +19 MB of shards, +15% byte-coverage and +18%
   PROGRESS lines. The tables would add +16% windows again. Before the fix of `compare_data` on main, each data window walked all
   60,723 `.rela.dyn` slots, about 1.3 ms a window. load_coverage over this shard alone (23,246 windows) took 31 s on
   the Mac, against 0.1 s without it. The fix probes only the window's own offsets. An earlier figure of 23–45 µs per
   window had been measured with an empty relocation table and was wrong.

   The follow-up for when `tools/byte_progress.py` is free: a data window that lists its records, each with
   its own owner and range, so that one window covers a run of records across owners. Alternatively, a catalogue that
   summarises data windows per shard instead of one PROGRESS line each. PROGRESS.md needs the second either way.
2. **Masked link fields.** `compare_data` accepts only eight-byte `R_X86_64_RELATIVE` fields with a `.rela.dyn` entry.
   The fields here are static and PC-relative. Once `byte_progress.py` can take them, the windows could carry them as
   relocations instead of filled bytes. The kinds needed:
   - `R_X86_64_PC32` FDE pc_begin, to a function;
   - `R_X86_64_PC32` FDE LSDA pointer, to a table;
   - the FDE CIE pointer, a section-relative distance that the assembler writes and LLD rewrites when it merges CIEs;
   - `R_X86_64_PC32` LSDA type entries, to a DW.ref slot;
   - the CIE personality pointer (indirect pcrel `sdata4`), for when the three CIEs are registered.

## Reproduce

```sh
p=research/work-items/RE-002-node115-unwind-data-windows
python3 $p/extract.py --plan                  # harnesses by record bytes
python3 $p/extract.py --run                   # Linux x86-64, rustc 1.95.0, GCC 13.3; JOBS=3
python3 $p/register.py                        # packet files, shard, data-windows.json
python3 $p/register.py --check                # no compiler needed; reports stale owners
python3 $p/register.py --refresh-owners       # owners again from the registry
python3 -m unittest tests.test_unwind_data_windows_115 -v
(cd $p && shasum -a 256 -c MANIFEST.sha256)
```

The extracted records are kept in `work/unwind-data/extract/`, one JSON file per harness, as they are in the object.
[offline.log](offline.log) has the output of the last two commands.
