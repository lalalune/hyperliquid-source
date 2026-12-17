# RE-010 · Second timed-router instance 0x55faa80 · #3924 / #3925

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of linked VAs: Capstone 5.0.7 decodes over complete FDE extents,
plus rustc 1.95.0 object output. Nothing was executed. Tested on main `3a4151f0d`.

## Question

[RE-010-node115-router-mode-guard](../RE-010-node115-router-mode-guard/README.md)
matched the timed router `0x55f99b0..0x55faa79` (4297 B) from Rust. The FDE
`0x55faa80..0x55fbb49` is the same size and is called from `0x551d1e4`. What
does it do?

## Result

`0x55faa80` is the **same timed router**, compiled for a second state layout.

- **Rust rebuild.** The guard packet's timed source was compiled with rustc
  1.95.0 and the guard's flags. The only change was the model `State`'s padding
  before `mode`, lengthened by 0xb70 bytes
  (`pre2: [u8; 0xb9a + 0xb70 - 0x6c]` in the aligned `roots.rs`).
- **Byte match.** The result equals `0x55faa80` at all 3905 bytes outside the 98
  relocation fields.
- **Jump table.** Its 92 landing offsets equal those of the native table
  `0x927c78`.
- **Control.** The guard's own pinned body, which uses the unshifted layout,
  differs at 18 bytes. All 18 fall inside the nine operands that move by 0xb70.
  The rebuild with the original layout reproduces the guard's body hash
  (`b45c8d24…`).

The behaviour is the guard model's 92-arm timed dispatch:

- the feature 0x32 gate;
- the clock or the 1e9 default;
- the arm-75 mode-3 guard;
- the elapsed record.

It runs over the second state and calls that state's handler instances.

## Same-size pairs, instruction by instruction

The "second" side is the path to `0x55faa80`. The "matched" side is the path to
`0x55f99b0`.

| Pair (second / matched) | Bytes | Instr. | Identical | Re-encoded, same target | Calls differing (equal FDE size) | Operands moved +0xb70 | Other |
|---|---:|---:|---:|---:|---:|---:|---|
| Timed router `0x55faa80` / `0x55f99b0` | 4297 | 1013 | 906 | 11 | 86 (82) | 9 | own table `0x927c78` / `0x927b08` |
| Only caller `0x551cb40` / `0x5536770` | 2281 | 457 | 420 | 15 | 3 (3) | 19 | none |
| Action router `0x54a2f90` / `0x54a3a00` | 2664 | 714 | 614 | 7 | 92 (92) | 0 | own table `0x92671c` / `0x92688c` |

Every differing operand is a call destination, the function's own jump table, or
a displacement or immediate exactly 0xb70 larger on the second side. Local
branches land at equal offsets. Both jump tables in each pair have equal landing
offsets. The recursive call sits at +0xda7 in both timed routers.

## Shifted state fields

Offsets use the router's own state register, with model names from the aligned
`roots.rs`. The insertion lies between 0x6c and 0xb9a: on both sides the slot63
arm reads `time` unmoved at +0x60/+0x68 (`0x55fbae6`, `0x55fbaee`).

| Model field | Matched offset | Second offset |
|---|---:|---:|
| `mode` | `0xb9a` | `0x170a` |
| `b` | `0xba0` | `0x1710` |
| `d` | `0xd88` | `0x18f8` |
| `v` | `0x3f08` | `0x4a78` |
| `enabled` | `0x42ad` | `0x4e1d` |

In the caller pair, 19 displacements move by the same amount:
`0xa18..0xa30` and `0xb78`/`0xb80` become `0x1588..0x15a0` and `0x16e8`/`0x16f0`,
and `0x3ca0..0x3ce0` becomes `0x4810..0x4850`. Its three distinct calls pair
equal-size bodies:

| Callee | Second | Matched | Size |
|---|---|---|---:|
| Selector | `0x4e0fd10` | `0x4e10080` | 873 B |
| Unnamed | `0x5551920` | `0x5551540` | 980 B |
| Router | `0x55faa80` | `0x55f99b0` | 4297 B |

## Call paths

These are every rel32 call site in `.text`; none of these functions is
address-taken.

**Second side:**

```
0x5a06600 -0x5a06db6-> 0x5486720 -0x5486d62/0x548726d-> 0x5601e50 -0x56052ea-> 0x54a2f90
  -0x54a385d-> 0x551cb40 -0x551d1e4-> 0x55faa80
```

**Matched side:**

```
0x5a04e40 -0x5a055b0-> 0x54897e0 -0x5489ea6/0x548a3ad-> 0x5605ee0 -0x56092d9-> 0x54a3a00
  -0x54a42cd-> 0x5536770 -0x5536e14-> 0x55f99b0
```

The action routers have further callers:

- `0x54a2f90` is also called from `0x55f4760` and `0x5866cb0`.
- `0x54a3a00` is also called from `0x55f4d60` and `0x5863ab0`.

Both engines have been described before:

- [RE-008-abci-digest-check-115](../RE-008-abci-digest-check-115/README.md)
  calls `0x5a04e40` "layout A" and `0x5a06600` "layout B". Those letters are not
  used here.
- [RE-009-node115-expected-root-provenance](../RE-009-node115-expected-root-provenance/README.md)
  puts action execution `0x5b30f30 -> 0x5863ab0 -> 0x54a3a00` on the matched
  side.

## Relocation fields of 0x55faa80

Each of the guard's 98 fields was resolved in `0x55faa80` and paired with its
matched destination:

| Kind | Count | Result |
|---|---:|---|
| PLT32, distinct destination | 86 | 82 pair bodies of equal FDE size; 4 differ (below) |
| PLT32, same destination | 5 | `clock 0x5c842e0` (two sites), `elapsed 0x5c84210`, `drop_in_place 0x5620aa0`, `_Unwind_Resume@plt 0x63f0a50` |
| GOTPCREL, same slot | 5 | `0x64e1028`, `0x64e7868`, `0x64e6a70`, `0x64e7870`, `0x64df4c0` |
| PC32, same datum | 1 | reassess literal `0x924f14` |
| PC32, jump table | 1 | `0x927c78` here, `0x927b08` on the matched side |

These four pairs differ in size and are **not explained**:

| Binding | Second | Matched |
|---|---|---|
| `vote_eth_finalized_withdrawal` | `0x54f2840` (713 B) | `0x54f2b10` (691 B) |
| `cvalidator` | `0x560ff80` (1405 B) | `0x560fa10` (1381 B) |
| `cwithdraw` | `0x55f56a0` (1099 B) | `0x55f52d0` (970 B) |
| `create_sub_account` | `0x5343700` (2621 B) | `0x5342e30` (2246 B) |

### Vault and sub-account handler pairs for lane #3925

The binding names are the guard's inferred names.

| Binding | Second | Matched | FDE bytes |
|---|---|---|---|
| `vault_modify` | `0x54a6e70` | `0x54a6c40` | 557 / 557 |
| `vault_transfer` | `0x532f980` | `0x532fa40` | 184 / 184 |
| `vault_distribute` | `0x53300a0` | `0x5330160` | 180 / 180 |
| `create_vault` | `0x532e920` | `0x532e770` | 421 / 421 |
| `net_child_vault_positions` | `0x5349ff0` | `0x534a630` | 1590 / 1590 |
| `sub_account_modify` | `0x4d527c0` | `0x4d52680` | 306 / 306 |
| `sub_account_transfer` | `0x5344c00` | `0x5344a10` | 487 / 487 |
| `sub_account_spot_transfer` | `0x534acf0` | `0x534aef0` | 506 / 506 |
| `create_sub_account` | `0x5343700` | `0x5342e30` | 2621 / 2246 |

## Controls

Each control edits an in-memory copy of the image. Each must fail the check
named for it, and does (7/7):

| Edit | Check that fails |
|---|---|
| State displacement `+0x2f6` moved by 8 | field shift |
| Jump-table entry 7 | jump table |
| Local `jmp` at `+0x51` | local branches |
| GOTPCREL call at `+0x38` redirected | rip data |
| `mov ebp, 1e9` immediate edited in **both** routers, which the pair comparison cannot see | Rust body |
| Recursive call aimed at the matched router | local branches |
| Extra `call 0x55faa80` written into the padding after the FDE | callers |

## Files and reproduction

- [verify.py](verify.py): all checks above. Every input it reads from the guard
  and aligned packets is pinned by SHA-256.
- [records.json](records.json): the regenerated record.
- [rebuild.json](rebuild.json): the rustc version, flags, the one-line patch,
  the unshifted build hash, and the shifted body's symbol, landing offsets,
  relocation list and bytes.
- [offline.log](offline.log): output of the commands below.
- [rebuilt.hex](rebuilt.hex): the shifted rustc body (4297 bytes) as hex, the
  registry source.
- [window.json](window.json): its 98 relocation fields (offset, kind, addend -4,
  binding, and the destination read from `0x55faa80`) and the
  `byte_progress.compare` result: 3947/4297 raw-equal, 3905/3905 equal outside
  392 field bytes. `verify.py` regenerates both files from rebuild.json and the
  image and requires equality.

```
python3 research/work-items/RE-010-node115-timed-router-second-instance/verify.py            # static, ~2 s
python3 research/work-items/RE-010-node115-timed-router-second-instance/verify.py --rebuild  # + rustc 1.95.0, ~3 s
```

## Registry window

`node115-fp-action-dispatch-timed-second-55faa80` in
`research/byte-windows/fp-action-dispatch.json` covers the complete FDE
`0x55faa80..0x55fbb49` (target body SHA-256 `575684a4…124c`). Its source is
`rebuilt.hex` at offset 0 (`250f164a…cd4c`), and its fields are
`window.json` `relocations`. This is a separate monomorphization at its own
address, not a repetition of the `0x55f99b0` window. The two routers differ in
nine state displacements, 86 call destinations and the jump table.

## Limits and unknowns

- Function names, type names and binding names are inferred from the guard
  model. The native type of the second state is unknown. Only its layout
  differs: 0xb70 bytes are inserted before `mode`, after `time`.
- The rebuild establishes compiled control flow, layout and binding positions.
  It adds no new semantics. The aligned harness tests (`cases.rs`) were not run
  on the shifted layout.
- Why the four handler pairs differ in size is not established.
- The action-router pair was compared at instruction level only; it was not
  rebuilt.

## Next step

Align `create_sub_account` `0x5343700` (2621 B) against `0x5342e30` (2246 B).
It is the one sub-account handler whose second instance is not a same-size
twin.
