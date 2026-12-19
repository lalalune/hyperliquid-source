# RE-001 #3920 · Dex-registry per-user flag writers (0x448d1f0, 0x448d3b0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. The captured program was never run.

- Component: `dex-registry` (#3920). Both functions were on the risk-p02 part list (#3916) only because of their addresses.
- Claim: two complete .eh_frame FDEs compare relocation-qualified with one Rust 1.95.0 build of [main.rs](main.rs):
  - `0x448d1f0..0x448d3ac` (444 B) matches `PerpDex::set_first`: 434/444 raw, 432/432 outside three relocation fields.
  - `0x448d3b0..0x448d56c` (444 B) matches `PerpDex::set_second`: 434/444 raw, 432/432 outside three relocation fields.
  Every call destination is checked in the target. Two new windows, no raw-equal window, no mismatch.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-001-i3920-dexreg-user-flags
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/uf cargo +1.95.0 test --release --offline --locked --manifest-path "$d/Cargo.toml"
python3 tests/test_dexreg_user_flags_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the packet twice from empty Cargo homes (opt-level 3, overflow checks, ThinLTO, 4 codegen units,
jemalloc, `src/node115-base` for `L1Map`, v0 symbols, saved objects), requires the two builds to agree, compares both
functions and rejects nine corruptions of each. `--write` refreshes `body.bin` (`set_first` first) and `records.json`.
[offline.log](offline.log) is the raw output, with the workspace prefix and cargo warning context removed.

## What the bodies do

Both take the 0x510-byte per-dex record also used by the asset setting writers
([RE-001-i3920-dexreg-asset-settings](../RE-001-i3920-dexreg-asset-settings/README.md)), a 20-byte user address by
reference and a bool, and return a `u16`-tagged result (`0x1a2` = `Ok(())`).

1. If the `Option<String>`-like field at `+0x378` is `None`, or the optional `L1Map` at `+0x408` is `None`, return
   error `0x19e`.
2. Look the user up in the map. In its small form this is a `memcmp` scan (import); in the large form it calls the
   `VecDeque<([u8; 20], Option<Flags>)>::binary_search_by` monomorph at FDE 0x455ada0.
3. If the user is absent or its value is `None` (2 in the first byte), return error `0x19d`. Otherwise store the bool
   into byte 0 (`set_first`) or byte 1 (`set_second`).
4. A cleanup path calls the error drop glue at FDE 0x44e0810.

The two bodies differ only in the stored byte offset.

| Object offset | Relocation | node #115 destination |
| --- | --- | --- |
| 195 | GOTPCRELX `memcmp` | import, `memcmp` |
| 314 | PLT32 `binary_search_by` | direct call, FDE 0x455ada0..0x455afe1 |
| 406 | PLT32 `drop_in_place::<DexError>` | direct call, FDE 0x44e0810..0x44e0b5a |

## Callers and ownership

- `set_first` is reached through GOT slot `0x64e7c88` by calls at `0x2c4d824`, `0x55b8954` and `0x55b9924`;
  `set_second` through slot `0x64e7c90` by calls at `0x2c4d855`, `0x55b8985` and `0x55b9955`.
- The caller FDEs `0x2c4d2f0`, `0x55b8420` and `0x55b93f0` are attributed to `dex-registry` in
  RE-001-node115-function-owners (`owners.tsv.gz`, rule inlined-location). The slots sit next to those of the other
  dex-registry writers (`0x64e7c18`, `0x64e7c78`), so the windows are filed under `dex-registry`.

## Inferences and limits

- All names are stand-ins. What the two flags mean and what the field at `+0x378` holds is not established.
- `DexError` is a model: its payload variants exist only to give the type out-of-line drop glue as in the target.
  Only the tags `0x19d`, `0x19e` and `0x1a2` are evidenced by these bodies.
- The map lookup helper, `memcmp` and the drop glue are not reconstructed or counted here.
