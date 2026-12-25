# RE-004 (`#3908` Batch 11): node #115 spendable amount, pair scale and spot collector FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, harness `one` crate `codegen-units = 1`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can three small `assets` FDEs with `spot_meta.rs` panic locations be reproduced from independently authored Rust?

## Result

3 complete first-party FDEs / 1,266 B, 0 non-relocation differences, from 3 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x3c0dc30..0x3c0de16` | 486 | 440 | 12 | first-party | `spendable`: what a user can spend on one side of a spot pair |
| `0x3d1a070..0x3d1a1fb` | 395 | 367 | 8 | first-party | `scale`: one of two constants for a spot pair |
| `0x59443d0..0x5944551` | 385 | 337 | 15 | first-party | `collect`: keep a spot id that has a live market |

## Observed semantics

`spendable` (`0x3c0dc30`) picks the pair's first token when its flag is set and the second token otherwise. It reads the user's balance row for that token and takes the first word minus the second, floored at 0, or 0 without a row. With the flag set it passes that amount, the token and the metadata at `+0x10` to the function in GOT slot `0x64e4ef0`. Otherwise it divides the amount by the last argument. The result is always present.

The harness also builds `set_frozen` (`0x3c4a580`, 432 B). `RE-010-node115-token-freeze-identity` registered that FDE first, so it is not claimed here. It works on the set at `+0x18` of a token row:

- If the `u32` at `+0x10` of the row is not 1 it returns error tag `0xee` with the text `already revoked token freeze privilege`.
- With the flag set it inserts the user. If the set already holds 1,000 or more users it returns error tag `0xee` with the text `exceeded user limit` instead.
- With the flag clear it removes the user.

`scale` (`0x3d1a070`) returns 100,000,000 when the pair's first token is in the set at `+0x200`, 1,000,000,000 when the token is not in the index map at `+0x48`, and 100,000,000 otherwise. In the last case it also looks the mapped value up in a second index map at `+0xd8`; only that lookup's bounds check can be observed.

`collect` (`0x59443d0`) looks an id up in an index map and the mapped index up in a table of 0x110-byte rows. If the row exists and its first `u32` is not 2, it appends the id to a list. Before that it loads the user's balances and calls `0x46de680` for the pair's two tokens, whose result is not used. It always returns 0.

## Modelling assumptions

- `collect`'s index map uses a multiply-and-rotate hash, read from `0x4ef4010`: multiplier `0xf1357aea2e62a9c5`, rotate left by 20. The hasher in the harness is written from that observation.
- That lookup sits in its own harness crate, `one`, with a single codegen unit. With 256 units `indexmap`'s two lookup functions land in different units and the body is 445 B instead of 385 B. This fits rustc merging small units in the much larger original crate, but that cause is an inference.
- `scale` copies the mapped value before the second lookup. Passing the reference gives 432 B instead of 395 B.
- `to_size`, the balance lookup and the map searches are call boundaries. Their bodies are stand-ins and are not claimed as matches.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic locations and both error texts were read separately from the target. Nothing here was executed from the captured binary.

Attempted, not matched, and not claimed:

- `0x46de680` (496 B): the first balance word of a pair's two tokens. The harness keeps a 472 B form because `collect` calls it.

## Replay

```sh
p=research/work-items/RE-004-i3908-b11-spendable-freeze-and-collect
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b11_spendable_freeze_and_collect_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

## Operand content (2026-12-19)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. 0x3c0dc30, 0x59443d0 (spend.rs) and 0x3d1a070 (weight.rs) reported the spot index at harness lines, while node 115 reports l1/src/spot_meta.rs:590:25 for all three. harness/l1/src/spot_meta.rs now holds an inline spot() helper on that line, generic over the row type because the ledger and weight views use different structs, and all three functions index through it. No function body changed. After the change every audited window passes, and census.py --verify --rebuild reproduces every committed body. The log is at the end of offline.log. Byte counts are unchanged. The lines of the node files between the recovered locations are not recovered.
