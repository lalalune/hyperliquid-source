# RE-010-i3924-action-dispatch-perp-dex-limits-wave3

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of all **12**
`action-dispatch` (`#3924`, `l1/src/action/vote_global.rs`) generic PerpDex
scalar limit setter FDEs (`605 B` each = **7,260 B**, **12/12 = 100.00% raw-equal**)
in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Grounding & Scope

- **Target:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component:** `action-dispatch` (`#3924`), called directly from `l1/src/action/vote_global.rs`
  (`0x28cd7a0..0x28d8ad0`, `0x538cd30..0x53a2a00`).
- **Semantics:** Updates a scalar `u64` limit across `Exchange<A>` (`NoopAux = ()` with
  `perp_dexs` at `+0x7c0`, or `LiveAux = [u8; 0xb70]` with `perp_dexs` at `+0x1330`):
  - `dex == None`: sets the global exchange field (`+0x41a8/+0x41b0/+0x41b8/+0x41d0` or `+0xb70`
    for `LiveAux`) and max-merges (`v.max(*slot)`) every HIP-3 `PerpDex` entry (`0x510` B stride)
    whose `opt_name` (`+0x378`) is `Some(_)`.
  - `dex == Some(name)`: validates `name.len() <= 100` (else `Err(DispatchError::TooLong)` = `0x158`),
    resolves `&mut PerpDex` via `PerpDexs::get_mut_by_name`, rejects native dex (`opt_name.is_none()`
    -> `Err(DispatchError::Err156)` = `0x156`), and writes `*dex_field(pd) = v`.
- **Zero-peeking 100% Relocation Placement (`72 / 72` placed, `0` surviving):**
  - `_rjem_sdallocx@got` (`0x64df4a0`): unique `.rela.dyn` `R_X86_64_RELATIVE -> 0x635de30` (`48` slots).
  - `PerpDexs::get_mut_by_name@got` (`0x64e6c18`): unique `.rela.dyn` `R_X86_64_RELATIVE -> 0x446b070`,
    anchored to already-registered held-out window `node115-fp-w5-dex-registry-446b070` (`12` slots).
  - `_Unwind_Resume@plt` (`0x63f0a50`): unique `.rela.plt` / `.dynsym` entry (`12` slots).

## Reconstructed FDEs (12 / 12 = 7,260 / 7,260 B = 100.00% Raw-Equal)

| VA | Size | Aux | Exchange Offset | PerpDex Offset | Placed Relocs | Raw-Equal |
| --- | ---: | --- | --- | --- | :---: | :---: |
| `0x28d9220` | 605 B | `NoopAux` | `+0x41d0` | `+0x498` | 6 / 6 | 100.00% |
| `0x28d9480` | 605 B | `NoopAux` | `+0x41b8` | `+0x480` | 6 / 6 | 100.00% |
| `0x28d96e0` | 605 B | `NoopAux` | `+0x41a8` | `+0x470` | 6 / 6 | 100.00% |
| `0x28d9940` | 605 B | `NoopAux` | `+0x41b0` | `+0x478` | 6 / 6 | 100.00% |
| `0x53a2eb0` | 605 B | `NoopAux` | `+0x41d0` | `+0x498` | 6 / 6 | 100.00% |
| `0x53a3110` | 605 B | `NoopAux` | `+0x41b8` | `+0x480` | 6 / 6 | 100.00% |
| `0x53a3580` | 605 B | `NoopAux` | `+0x41a8` | `+0x470` | 6 / 6 | 100.00% |
| `0x53a37e0` | 605 B | `LiveAux` | `+0x4d40` | `+0x498` | 6 / 6 | 100.00% |
| `0x53a3a40` | 605 B | `NoopAux` | `+0x41b0` | `+0x478` | 6 / 6 | 100.00% |
| `0x53a3ca0` | 605 B | `LiveAux` | `+0x4d18` | `+0x470` | 6 / 6 | 100.00% |
| `0x53a3f00` | 605 B | `LiveAux` | `+0x4d20` | `+0x478` | 6 / 6 | 100.00% |
| `0x53a4160` | 605 B | `LiveAux` | `+0x4d28` | `+0x480` | 6 / 6 | 100.00% |

## Reproduction

```bash
python3 -O -B research/work-items/RE-010-i3924-action-dispatch-perp-dex-limits-wave3/verify.py --double-build --rust-tests --stage
python3 -O -B -m unittest tests/test_action_dispatch_i3924_perp_dex_limits_wave3_115.py
```
