# RE-004 (`#3908` Batch 15): node #115 token credit event FDEs

- **Component ID**: `assets` (GitHub issue `#3908`, `RE-004`)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Coordinates**: ELF virtual addresses; bounds are exact `.eh_frame` FDEs (`tools/fde_extents.py`)
- **Build**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, harness `l1` crate `codegen-units = 256`, `tikv-jemallocator` 0.6.0 as global allocator from `src/node115-risk-spot-keyed-refresh/vendor`, harness crates `#![forbid(unsafe_code)]`
- **Claim status**: observation for the byte comparisons; all names and field meanings are inferences. The `identity` gate stays `false`.

## Bounded question

Can two `assets` FDEs with a `spot_meta.rs` panic location be reproduced from independently authored Rust?

## Result

2 complete first-party FDEs / 1,104 B, 0 non-relocation differences, from 2 distinct compiled bodies.

| FDE | Bytes | Raw-equal | Reloc sites | Attribution | Reconstruction |
| --- | ---: | ---: | ---: | --- | --- |
| `0x54f2dd0..0x54f2ff8` | 552 | 500 | 16 | first-party | `reward`: record a token credit for one user, event sink at `+0xb9b` |
| `0x54f3000..0x54f3228` | 552 | 500 | 16 | first-party | `reward`: the same, event sink at `+0x7c0` |

## Observed semantics

Both functions take a state, a pointer to 20 bytes, a `u64` amount and a token number, and return an `f64`. They differ only in two state offsets: the byte passed to the hash (`+0xb9a` or `+0x170a`) and the sink (`+0xb9b` or `+0x7c0`).

- An amount of zero returns 0.0 and does nothing else.
- Otherwise the function in GOT slot `0x64e5050` gives a string for the token, and the 20 bytes go into a one-element vector.
- If the `u32` at `+0x00` is 1, `0x421dc00` computes 32 bytes from the byte above, the words at `+0x28` and `+0x08`, and 0. Otherwise the 32 bytes are zero.
- The amount is converted to `f64` and divided by the entry of the table at `0x7cab68` selected by the byte at `+0x49` of the token row. The table holds powers of ten.
- The vector, the 12 bytes at `+0x60`, the 32 bytes and an event with capacity-niche tag 18 (string and scaled amount) go to the function in GOT slot `0x64e6ad0`.
- The scaled amount is computed again and returned. A missing token row panics at `spot_meta.rs:119:33`.

## Modelling assumptions

- The 20 bytes are taken to be a user address, the 12 bytes a time and the 32 bytes a hash. These are inferences.
- Only the event's tag, the two fields and the enum size (0xb0 B) are modelled. The other variants are placeholders with no claimed meaning.
- The boundary for `0x421dc00` may panic. Without that the compiler drops one cleanup path and the body is 531 B.

## Unwind records, 2026-12-24

Observation, last section of offline.log: with the harness linked, tools/unwind_compare_115.py reports the .eh_frame
FDE, CIE, personality and LSDA of both functions as equal to node 115. Before this change the LSDA call-site table lacked
two entries with no landing pad: start 0x0 length 0x94, and start 0xa8 length 0xf3. In node 115 they cover the calls through GOT slot
0x64e5050 at +0x32 and the event sink at +0x162. The harness stubs token_name and Sink::send only called
black_box, so rustc inferred them nounwind and dropped the entries. Each stub now has a panic path behind black_box of false.
Inference: the real callees can unwind. The code bodies are unchanged: census.py --verify --rebuild reproduces bodies.bin.

## Limitations

Relocation targets are not placed: calls, GOT slots, strings, constants and `Location` pointers are masked. The panic location was read separately from the target. Nothing here was executed from the captured binary.

## Replay

```sh
p=research/work-items/RE-004-i3908-b15-token-credit-events
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_assets_i3908_b15_token_credit_events_115
```

The rebuild compiles the vendored jemalloc C source, so it needs `make` and a C compiler.

Negative controls in the test module: a flipped non-relocation byte in each window, a shifted FDE bound and a foreign dependency tag must each fail verification. Output: [offline.log](offline.log).

Follow-up (2026-12-22): tools/panic_locations_115.py reads every Location that #115 loads in the windows; the operand audit had not reached the token lookup at l1/src/spot_meta.rs:119:33 (0x54f2dd0, 0x54f3000). The lookup now sits on that line in harness l1/src/spot_meta.rs (other lines not recovered). Census rebuild unchanged, all first-party locations covered (offline.log).
