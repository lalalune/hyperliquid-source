# RE-002 / #11391: node #115 LTO mode, controlled four-way build

- Component ID: `foundation` (build provenance, build plan field `profile.lto`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `ac481d06fe`.
- Claim status: observation (build comparisons) and scoped inference (`lto = "thin"`).
  No byte window, coverage or gate is added.
- Question (#11391 "Decide the LTO mode"): build the requests harness
  `RE-002-node115-deps-wave-requests` with LTO off, thin and fat at 16 codegen
  units. How many windows does each reproduce, and which functions does only
  one mode reproduce?
- Answer: **thin** reproduces 229 of the harness's 250 registered FDEs. Off
  reproduces 2, Cargo `false` (thin-local) 7 and fat 0. Across all of #115,
  thin matches 29,005 FDEs, `false` 21,697, off 1,537 and fat 684.

## Reproduce

From the repository root, offline (all crates are path dependencies of the
harness; nothing is fetched), rustc/cargo 1.95.0, Python 3.12, GNU ar/nm:

```sh
p=research/work-items/RE-002-i11391-lto-mode-pair
bash $p/lto_build.sh                                   # work/i11391-lto/{off,false,thin,fat}
OUT=$PWD/work/i11391-lto2 bash $p/lto_build.sh         # second, independent build
python3 -B $p/verify.py                                # compares both roots, checks lto-modes.json and the manifest
```

`lto_build.sh` runs `cargo build --release --offline --locked` on the harness
four times. Only `CARGO_PROFILE_RELEASE_LTO` changes (`off`, `false`, `thin`,
`fat`); `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`, opt-level 3, overflow checks
and `RUSTFLAGS="-C save-temps --remap-path-prefix=…"` are fixed. Each build
takes 30-60 s on 16 cores. `lto_compare.py` reads the objects and the linked
`requests` executable; nothing is run.

## Method

- **Linked code only.** With thin or fat LTO the dependency rlibs hold only LLVM
  bitcode, and the loose per-crate `.o` files that `-C save-temps` leaves in
  `deps/` are not linked. A function counts only if one of its symbol names is
  defined in that build's linked `requests` executable (`nm --defined-only`).
  For comparison the packet also reports all loose `.o` files, the selection the
  harness census used. Both selections give the same record counts.
- **Registered records.** For each of the 250 records in the harness's
  `census.json`, the complete #115 FDE is compared with every same-length linked
  function using `tools/byte_progress.compare`, masking that function's own
  relocation fields.
- **Whole image.** The harness records were selected from thin builds, so they
  favour thin. To remove that bias, every linked function with at least 36
  unmasked bytes and only PC32/PLT32/GOTPCREL(X) fields is also compared with
  every #115 FDE of the same length.
- **Controls.** Flipping the low bit of the first byte of every target FDE
  reproduces 0 records in every mode. A second, independent set of four builds
  (`work/i11391-lto2`) gives an identical `lto-modes.json`.

## Results (`lto-modes.json`)

| LTO mode | Linked functions | Records reproduced (of 250) | Record bytes | Whole-image FDEs | Whole-image bytes | FDEs only this mode |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `off` | 15,735 | 2 | 162 | 1,537 | 444,574 | 121 |
| `false` (thin-local) | 8,495 | 7 | 2,654 | 21,697 | 3,470,166 | 4 |
| `thin` | 4,726 | 229 | 703,657 | 29,005 | 9,680,957 | 7,271 |
| `fat` | 3,572 | 0 | 0 | 684 | 117,713 | 27 |

Per-record patterns (order off, false, thin, fat): 223 `0010` (thin only),
4 `0110`, 2 `1110`, 1 `0100`, 20 `0000`. The one record that only `false`
reproduces is `node115-deps-wave-requests-5692a20`, a serde
`ContentDeserializer` function. The 20 records that no mode reproduces were
registered from the harness's other builds (2, 5, 12 or 32 units, or the
`shared` feature); this test holds 16 units and no features. The FDE addresses
matched by only one mode are listed in `whole_image.only_this_mode`.

## Inference and limitations

- Thin LTO reproduces 32 times as many registered records as any other mode.
  It also matches 2.8 times the whole-image bytes of `false`, and 7,271 FDEs
  that no other mode produces. Fat LTO reproduces none of the records. The
  `profile.lto` row is inferred `thin` for crates compiled like this
  serde/rmp-serde/serde_json harness.
- 121 FDEs match only `off`, 27 only `fat` and 4 only `false`. They are not
  examined here: they are small generic bodies, and a shape can coincide across
  inlining contexts. They do not change the ranking. Per-crate overrides are
  not excluded.
- This corrects `RE-002-node115-private-forks-patch-analysis`, which listed
  `lto = false` among "verified" release flags. Its original value is kept in
  `records.json` as `lto_as_originally_recorded`.
- `codegen-units` is held at 16 and is not tested here.

Next question: which `codegen-units` values reproduce the thin-only FDEs?
Rebuild thin at 1, 4, 16, 64 and 256 units and diff the per-record pattern.
