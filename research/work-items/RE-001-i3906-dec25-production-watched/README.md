# RE-001 #3906: production client watch list, two 255-byte FDEs (`0x1565360`, `0x1568840`)

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet uses static ELF reading and offline rustc 1.95.0 compilation only.
Neither the captured node nor any built binary was executed.

## Result

Two complete `.eh_frame` FDEs are rebuilt. Each is **255 B with 223/223
non-relocation bytes equal (223 raw-equal)** and 8 relocations, all resolved
in #115. Together they register **510 B** in shard
`research/byte-windows/fp-foundation-3906-dec25-production-watched.json`.
The two target bodies are byte-identical. Both are matched by the same compiled
function, and each window is checked separately against its own FDE.

## Observations (#115)

- The vtable is at `0x63fe5b8`: drop `0`, size `0`, align `1`. Slot `+0x18` is
  `0x1568840`, and slots `+0x20` and `+0x28` are both `0x1565360`. The monitor
  `0x1565f40` calls slot `+0x28` at `0x1566881`.
- The body allocates 40 bytes first (the vec buffer) and then 23 bytes. It
  copies `/tmp/zip_and_upload_ren` from `0x4677e1`: 16 bytes through `xmm0`,
  plus an 8-byte immediate at offset 15. The entry is then: tag `0` (qword)
  at `+0x00`, String `{cap 23, ptr, len 23}` at `+0x08`, and f64
  `0x409c200000000000` = 1800.0 at `+0x20`. It returns `Vec {cap 1, ptr, len 1}`.
- It builds an emptied `vec::IntoIter` on the stack (`buf = ptr = end = 8`,
  `cap = 0`) and passes it to `0x153e360` (drop of `IntoIter<40-byte entry>`;
  stride `/40` via `0xcccccccccccccccd`, frees the String at `+0x08/+0x10`).
  This is the state that in-place collection (`forget_allocation_drop_remaining`)
  leaves behind. The same drop is called by the monitor at `0x156776a`.
- The consumer reads the tag as a qword and treats `2` as the end of the
  iteration (`0x1566910`, the `Option` niche). In `0x1567c10`, tag 1 takes the
  `find` listing ([file-age packet](../RE-001-node115-foundation-file-age/README.md)).
  So the tag is a two-variant enum whose discriminant is widened to the String's
  alignment. The monitor loads `+0x20` as the base threshold (`0x156691f`,
  [client-age packet](../RE-001-node115-foundation-production/client-age/README.md)).

## Inference and build device

- Source: `vec![Watched { path: File(String), max_age_secs: 1800.0 }]
  .into_iter().map(|w| w).collect()`. Without an in-place adapter the shape
  differs (controls below). The adapter body is not observable: any identity-like
  `map` folds to the same code, and the closure is not claimed.
- **Build device:** the model crate is an **incremental** 16-unit rlib with
  embedded bitcode, linked with ThinLTO. A non-incremental rlib, or one
  incremental unit, folds the IntoIter drop into the caller (198 B). The target
  keeps the drop as a call to a separate function in a different region
  (`0x153e360`), which is consistent with that glue living in another unit.
  The build device does not establish how #115's crate was compiled.
- Why there are two copies (one per code unit, or two methods with identical
  bodies) is not determined. The slot names are not recovered.

## Relocations (each window)

| Offset | Destination | Meaning |
| ---: | --- | --- |
| 17, 40 | GOT `0x64df480` → `0x6355830` | `_rjem_malloc` |
| 56 | `0x4677e1` | 23 equal read-only bytes `/tmp/zip_and_upload_ren` |
| 179 | `0x153e360` | `drop_in_place::<IntoIter<Watched>>` (registered) |
| 206 | GOT `0x64df490` → `0x141e251` | `handle_alloc_error` |
| 222 | GOT `0x64df498` → `0x141e264` | `raw_vec::handle_error` |
| 243 | GOT `0x64df4a0` → `0x635de30` | `_rjem_sdallocx` |
| 251 | `0x63f0a50` | `_Unwind_Resume` |

## Negative controls

| Control | Result |
| --- | --- |
| Non-incremental model rlib | 198 B (target 255 B) |
| One incremental unit | 198 B |
| List returned without `into_iter().map().collect()` | 198 B |
| `into_iter().collect()` (no adapter, the `SpecFromIter` buffer reuse) | 234 B |
| Committed body with one flipped bit | rejected at offset 0 |

## Implementation

`src/node115-base/src/production.rs` adds `WatchedPath` (`File`/`Tree`),
`Watched` and `client_watched()`, written the same way as the harness. Tests in
`src/node115-base/tests/production_watched.rs` check the entry, the 40-byte
size, the capacity-1 allocation, the mapping to `fod_age::FileOrTree`, and
that `client_age_restart` samples the listed path. The age boundary is checked
at the base threshold (equal keeps the client, strictly above is stale, and
grace never samples). Wiring the list into the outer monitor loop is still open.

## Reproduce

```sh
d=research/work-items/RE-001-i3906-dec25-production-watched
python3 -B $d/rebuild.py --check
python3 -B $d/rebuild.py --rebuild      # run twice: clean temp dir, fresh incremental dir
python3 -B $d/rebuild.py --negatives
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test production_watched
python3 -m unittest tests/test_foundation_i3906_dec25_production_watched_115.py
```

[offline.log](offline.log) holds the actual output. No progress gate changes.
