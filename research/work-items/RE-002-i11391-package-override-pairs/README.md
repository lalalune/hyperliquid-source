# RE-002 #11391: per-package overrides, crate content and an inline threshold against the #115 tokio `raw::dealloc` forms

- Component ID: `foundation` (build provenance; build plan fields `profile.codegen_units` and
  `profile.rustflags`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `a9b5a57ccc`.
- Claim status: observation (59 controlled offline builds compared with #115 under relocation masks)
  and scoped inferences stated below. No byte window, coverage or gate is added.
- Source: the project-authored (MIT) harness of `RE-002-i11389-tokio-dealloc-cgu4` (tokio 1.53.1,
  tikv-jemallocator 0.6.0 from the box's offline cargo registry, its `Cargo.lock` unchanged) and the
  `RE-002-node115-deps-wave-requests` probe. Nothing was downloaded; nothing was executed.

## Question

The build plan cited the tokio `raw::dealloc` forms as a codegen-units conflict: #115 holds 68-byte,
346/355-byte and 379-byte bodies at once, and one harness gives them at 1-2, 4 and 5-32 units. The
brief asked whether a per-package `codegen-units` or `opt-level` override explains this better than one
global value. Lane i11388 (PR #12358, `RE-002-i11388-fee-history-drop-inlining`) also proposed a non-default
LLVM inline threshold (`-inline-threshold=180`) for `profile.rustflags`.

## Method

`pkg_override.py --build` builds the dealloc harness (20 spawned future types, all in the binary crate
`hl_tcell_bin`) in 47 variants. Each changes one thing against a control: a Cargo
`--config profile.release.package.<pkg>...` override, the global unit count, the number of spawned
future types (`extra_futures` adds `F<N>` spawns, `keep_futures` keeps the first k), or extra RUSTFLAGS.
`--collect` reads every post-ThinLTO object (`-C save-temps`) and extracts each `raw::dealloc` body with
the crate of the codegen module that holds it. It then compares each distinct body (475) with every complete #115 `.text` FDE
of its length (`tools/byte_progress.compare`, the body's own relocation fields masked).
`inline_build.sh` and `inline_compare.py` rebuild the requests probe (thin LTO, 16 units) with
`-C llvm-args=-inline-threshold=180/225/300`. They score it with the FDE test of
`RE-002-i11391-codegen-units-sweep`: 250 registered records, a corrupted-first-byte control, and the whole image.

## Results (`variants.json`, `inline-pairs.json`)

Every future-type instantiation (40 bodies per build) sits in an `hl_tcell_bin` module. Only one `dealloc` per build sits in a tokio module,
for a tokio-internal task.

| Variant (global units; override) | `hl_tcell_bin` bodies | #115 FDEs matched |
| --- | --- | ---: |
| 4 | 38 x 346 + 2 x 355 (out-of-line `Box<dyn Any>` drop) | 16 |
| 16 | 38 x 379 + 2 x 388 | 38 + 6 |
| 1 | 40 x 68 | 51 |
| 4; tokio 16 / `"*"` 16 / tokio opt-level 2 | **identical to 4** | 16 |
| 16; tokio 4 / tokio 1 | **identical to 16** | 44 |
| 16; hl_tcell_bin 4 | identical to global 4 | 16 |
| 4; hl_tcell_bin 16 | identical to global 16 | 44 |
| 16; hl_tcell_bin 1 | identical to global 1 | 51 |
| opt-level 3, 2 / 3-4 / 5, 6, 8, 12, 24, 32, 64, 128, 256 units | 68 / 346+355 / 379+388 (one body set for 5-256) | |
| 80, 160, 320 future types at 4, 16, 32, 64 units | identical bodies per content at every unit count; 379 (38 #115), **370 (8 #115), 373 (6 #115)**, 358, 376, 388; no 346 | 58 |
| 5 future types at 4, 8, 16 units | 8 x 379 + 2 x 388 (identical) | 22 |
| 80 future types at 1, 2 units | 160 x 68 | 51 |
| hl_tcell_bin opt-level 1 or 2 (4 or 16 units); inline-threshold 225 | 40 x 230 (one body set) | 6 |
| hl_tcell_bin opt-level `s`; inline-threshold 180 (4 or 16 units) | 40 x 147 | **0** |
| inline-threshold 120 | 38 x 170 + 2 x 179 | **0** |
| 80 future types, inline-threshold 180 | 148 x 147 + 12 x 141 | **0** |

The tokio-internal body follows tokio's own setting only: 68 B at tokio units 1-12, 5 B at 16, 214 B at 24-256.

Requests probe, thin LTO, 16 units (`inline-pairs.json`):

| RUSTFLAGS extra | Records (of 250) | #115 FDEs matched | base only | variant only |
| --- | ---: | ---: | ---: | ---: |
| none | **229** | 28,993 | | |
| `-C llvm-args=-inline-threshold=180` | 15 | 6,756 | 22,396 | 159 |
| `-C llvm-args=-inline-threshold=225` | 28 | 6,930 | 22,194 | 131 |
| `-C llvm-args=-inline-threshold=300` | 27 | 5,792 | 23,277 | 76 |

No corrupted record target is reproduced. Lane i11388's sites 0x2a1fd20 and 0x29e4c10 are not among the variant-only FDEs
(the probe does not contain that code).

## Inferences

- **A tokio package override does not explain the #115 forms.** A generic tokio function is compiled
  in the crate that instantiates it, under that crate's profile. Overriding tokio's `codegen-units` (1, 4,
  16), its `opt-level` (2) or every dependency's units leaves all 40 spawning-crate bodies byte-identical.
  The spawning crate's own value fully determines them. The forms in #115 therefore reflect the
  crates that spawn the futures, not tokio's profile.
- **The 346/355 form does not identify a unit count.** At opt-level 3 it appears only at 3-4 units, and only
  with the 20-future content. With 5 or 80 future types, 4 units give the same bodies as 16 units (379 B).
  The form is a partition-content effect. The build plan's "346 B needs 4 units" conflict is withdrawn as evidence
  against one global value. The 346 form is still not reproduced at 16 units.
- **The 370/373 #115 forms appear at 4 to 64 units** once the crate spawns 80 or more future types (8 and 6
  #115 FDEs matched), consistent with the default 16.
- **The 230 form does not identify an opt-level.** It matches 6 #115 FDEs, and in this harness only
  opt-level 1/2 or inline-threshold 225 produce it. But the opt-level 3, 16-unit lane of
  `RE-002-i3929-dep-coverage-wave2` reproduces one of them (0x1470340) with other futures. So no per-package
  opt-level override is inferred.
- **A global `-C llvm-args=-inline-threshold=180` is disfavoured.** The requests probe loses 214 of
  229 records and 22,396 of 28,993 FDEs. In the dealloc harness it yields bodies that match no #115 FDE, where the default
  threshold matches 54 (38 x 379 B, 16 x 346/355 B). 225 and 300 fail the same way. A per-crate
  override for the crate holding 0x2a1fd20, or PGO, is not tested and stays open.

## Unknowns and limitations

- The harness is one crate. The partition of a large #115 crate at 16 units is not modelled, so the 346 form
  and the 68 form at 16 units remain unreproduced. `profile.codegen_units` stays unresolved.
- The threshold variants set RUSTFLAGS for every crate of the build. Other ways to lower inlining (PGO, `-C
  llvm-args=-inlinehint-threshold`, per-crate RUSTFLAGS through a build wrapper) are not tested.
- Per-package overrides of first-party crates other than in this shape test are not observed.

## Reproduce

```sh
p=research/work-items/RE-002-i11391-package-override-pairs
python3 -B $p/pkg_override.py --build work/i11391-pko && python3 -B $p/pkg_override.py --collect work/i11391-pko
python3 -B $p/pkg_override.py --build work/i11391-pko-b && python3 -B $p/pkg_override.py --compare work/i11391-pko-b
bash $p/inline_build.sh && OUT=$PWD/work/i11391-inline2 bash $p/inline_build.sh
python3 -B $p/inline_compare.py work/i11391-inline work/i11391-inline2
python3 -B $p/verify.py [--rebuild-root work/i11391-pko-b]
```

Each harness build takes about 12 s (40 s with 300 extra futures) and each requests build about 40 s on 16 vCPUs. The raw output is in [offline.log](offline.log).
`verify.py` needs only the committed files and the pinned binary. It recomputes every #115 qualification of the
475 distinct bodies, asserts each claim above, checks the opt-level 3 wave2 body at 0x1470340, runs a
one-byte mutation control, and checks `MANIFEST.sha256`.

Next question: build a crate with as many spawned future types as a large #115 crate at 16 units, interleaved with other code, to see whether a 16-unit partition gives the 346/355 and 68 forms. Separately, test the inline-threshold candidate on the single crate that holds 0x2a1fd20.
