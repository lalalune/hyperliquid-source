# RE-004: #115 writes TWAP-state quantities as `{:.10}` text, not through WireQty

- Component ID: RE-004 `assets` ([#3908](https://github.com/lalalune/hyperliquid-source/issues/3908)).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `98067e4252`. No reference source for the node code.
  `fmt_ref.rs` is new MIT code compiled with the toolchain that the target's
  `.comment` names (rustc 1.95.0, `59807616e 2026-04-14`). The libcore object it is
  compared with comes from that toolchain's own sysroot. Nothing from it is copied.
- Claim status: observation for the FDE extents, call and tail-jump edges, RELATIVE
  and GLOB_DAT slots, RIP-relative operands, instruction bytes, the regenerated field
  tables and the interpreted results of `0x44a61d0`. Inference, labelled where it is
  used: field roles, the container names and the claim that the map serialized at
  `+0x1c8` is the one that `0x2b7d0a0` stores there.
- Scope included:
  - the path from the TWAP maps of `0x2b7d0a0` to the text of one quantity;
  - the field table of the state writer `0x2ed8740` and the parent writer `0x2f13180`;
  - `0x44a61d0` from its entry, with its `format_inner` call replaced by a hook.
- Scope excluded:
  - the dynamic route from the `Box` that `0x2a56420` returns to the call of
    `0x2f13180` (an async poll, `0x2978c30`, reached only through slot `0x6442cd8`);
  - the source of the second map (`0x23792e0`), the bodies of `format_inner`
    and the exact-mode float formatter, and the other field writers;
  - every progress gate.

## Why

The continuation of the `0x229c670` trace asked where the binary64 amounts of the TWAP
state items go: ryu, `f64` Display or the WireQty formatter `0x41c57f0`. This packet
follows them to their JSON text.

## Reproduce

From the repository root, with Python 3, `ar` and the 1.95.0 toolchain installed
through rustup:

```sh
packet=research/work-items/RE-004-node115-twap-state-number-text
python3 "$packet/verify.py" --check
sha256sum -c "$packet/MANIFEST.sha256"
```

`verify.py` loads the pinned ELF with `tools/x86_115.py` as data. It runs no part of
it natively. It compiles `fmt_ref.rs` to LLVM IR in a temporary directory and reads
the libcore rlib with `ar`. `--check` compares the regenerated `records.json`.
`offline.log` is the output of both runs.

## Evidence

Function extents are exact FDEs (exclusive ends):

| Function | End | Bytes | Role (inferred) |
| --- | --- | ---: | --- |
| `0x2a56420` | `0x2a56b3e` | 1,822 | calls `0x2b7d0a0` (`0x2a56680`, `0x2a566fd`), boxes 0x248 bytes |
| `0x2b7d0a0` | `0x2b7ee4f` | 7,599 | builds both TWAP maps, stores the merged one at out `+0x1c8` |
| `0x229c670` | `0x229cf20` | 2,224 | iterator `next`, called at `0x236d52f` and `0x236d6f6` |
| `0x2dafe60` | `0x2daff6f` | 271 | sorts a Vec and builds an L1Map |
| `0x2dc6610` | `0x2dc6e53` | 2,115 | L1Map insert |
| `0x2f13180` | `0x2f134a9` | 809 | struct writer; `+0x1c8` is `twapStates` |
| `0x2ebe9d0` | `0x2ebec07` | 567 | `"twapStates":` and the L1Map iterator |
| `0x2eb29b0` | `0x2eb346d` | 2,749 | `[[key,state],...]` |
| `0x2ed8740` | `0x2ed89e5` | 677 | TWAP state object |
| `0x2ebfd30` | `0x2ebfeb0` | 384 | binary64 field: `"name":` then tail jump to `0x2edf980` |
| `0x2edf980` | `0x2edfa63` | 227 | binary64 value: load, `0x44a61d0`, quote, escape |
| `0x44a61d0` | `0x44a6312` | 322 | binary64 to text |
| `0x1688740` | `0x1688774` | 52 | `<f64 as Display>::fmt` (identity below) |

`records.json` holds all 28 extents with body SHA-256, 25 edges and 67 byte anchors.

1. **Writer.** `0x2b7d0a0` saves its out pointer at `[rsp+0x2e0]` (`0x2b7d0b7`).
   It builds map A at `rsp+0x390` from the `0x229c670` items (`0x2b7d539`
   `0x236d510`, `0x2b7d549` `0x2dafe60`) and map B at `rsp+0x430` (`0x2b7e185`
   `0x23792e0`, `0x2b7e19f` `0x2dafe60`). It drains A: ring items are 128 bytes
   (`shl rcx,7` at `0x2b7e388`), key at `+0`, state at `+8`, and tag 2 ends the
   drain (`0x2b7e3f2`). Tree keys are at node `+8` and states at node
   `+0x60 + 0x78*i` (`0x2b7e439`..`0x2b7e442`). Each pair goes into B with
   `0x2dc6610` (`0x2b7e545`, map `r14 = rsp+0x430`). B is copied to `rsp+0x260`
   (`0x2b7e70c`..`0x2b7e726`) and stored to out `+0x1c8`/`+0x1d8`
   (`0x2b7e91d`, `0x2b7e924`, with `rbx = [rsp+0x2e0]` from `0x2b7e76d`).
   `0x2a56420` allocates `0x248` bytes (`0x2a56685`) and copies the out buffer into them.
2. **Reader.** `0x2f13180` passes `rbx+0x1c8` (`0x2f1338f`) to `0x2f15e00`, which
   loads `"twapStates"` (`0x6441a6`, length 10) and tail-jumps to `0x2ebe9d0`.
   That function writes `"twapStates":` and builds an iterator. It takes the tree path when
   word 0 is `i64::MIN` (`neg` overflow, `0x2ebea7f`), else two ring slices of
   128-byte items. `0x2eb29b0` writes `[`, then per entry `[`, the key (`0x2eac1f0`),
   `,`, the state (`0x2ed8740`) and `]`. It reads the same layouts: ring state at
   item `+8`, tree key at node `+8+8*i`, state at node `+0x60+0x78*i`, edges at
   `+0x590`. The parent has 17 regenerated fields, in order: `clearinghouseState`
   `+0xb8`, `leadingVaults` `+0x128`, `totalVaultEquity` `+0x1e8`, `openOrders`
   `+0x140`, `agentAddress` `+0x22c`, `agentValidUntil`, `cumLedger` `+0x1f0`, `meta`
   `+0x158`, `assetCtxs` `+0x198`, `serverTime` `+0x1f8`, `isVault` `+0x241`, `user`
   `+0x218`, `twapStates` `+0x1c8`, `spotState` `+0x10`, `spotAssetCtxs` `+0x1b0`,
   `optOutOfSpotDusting` `+0x242` and `perpsAtOpenInterestCap`. Two wrapper offsets
   are not resolved by the pattern. Every resolved offset lies inside one of the 34 out
   stores that `0x2b7d0a0` makes after `0x2b7e76d`, or inside its `0xa8`-byte memcpy to
   `+0x10`. That agreement, the `0x248` box and the single `+0x1c8` field are the
   evidence that the two functions share the struct. The call route between them is
   not traced.
3. **State object.** `0x2ed8740` writes `{` and then 12 fields (name, state offset, writer):
   `coin` `+0x10` `0x2ec25a0`, `user` `+0x60` `0x2ec45d0`, `side` `+0x74` `0x2ebe5c0`,
   `sz` `+0x38`, `executedSz` `+0x40`, `executedNtl` `+0x48` (all `0x2ebfd30`),
   `minutes` `+0x50` `0x2ebf720`, `reduceOnly` `+0x75` and `randomize` `+0x76`
   (`0x2ebc090`), `timestamp` `+0x58` `0x2ebf720`, `trigger` `+0x28` (wrapper
   `0x2ed8f80` to `0x2ec33e0`) and `stopPx` `+0` `0x2ec4170`. `0x2ebf720` writes
   through the integer key writer `0x2eac1f0` (`0x2ebf7cc`). `trigger` is `null`
   when the byte at its `+8` is 2 (`0x2ec3486`). Otherwise `0x2ed89f0` writes
   `{px, above}`, with `px` through `0x2ebfd30`. `stopPx` writes `null` when the
   byte at `+0` is 0. Otherwise it passes `+8` to `0x2edf980` (`0x2ec4216`,
   `0x2ec421b`). State word 0 is the Option tag whose value 2 ends the drain in step 1.
4. **Value.** `0x2ebfd30` writes `"name":` and tail-jumps to `0x2edf980` (`0x2ebfdea`).
   `0x2edf980` does `movsd xmm0,[rdi]` (`0x2edf98c`) and calls through RELATIVE slot
   `0x64e5bd8 -> 0x44a61d0` (`0x2edf995`). It writes `"`, the escaped String
   (`0x2ecabd0`) and `"`, then frees the String. No binary64 field of this
   object is written as a JSON number.
5. **Text.** `0x44a61d0` stores `xmm0` at `[rsp+0x20]` and builds the argument pair
   `(&x, [0x64e0a78] = 0x1688740)`. It calls `[0x64df6e8] = 0x141e3a0` with template
   `0x459898`. The template bytes are `c5 20000070 0a00 00`.
   - **Template.** `fmt_ref.rs` compiled with rustc 1.95.0 gives exactly these 8 bytes for
     `format!("{:.10}", x)`, which passes `<f64 as Display>::fmt`. `{:.10?}` shares the
     bytes but passes `Debug::fmt`. `{:.9}` (`c520000070090000`), `{:10}`
     (`c3200000680a0000`) and `{}` (`c000`) differ.
   - **Display identity.** The 52 bytes of `0x1688740` equal the libcore object's
     `_RNvXs7_NtNtCsgEmfK2I1SDS_4core3fmt5floatdNtB7_7Display3fmt` outside its two
     PLT32 fields. Those fields point to `float_to_decimal_common_shortest<f64>` and
     `float_to_decimal_common_exact<f64>`, which are `0x167c040` and `0x167bc20` in the
     target. With the precision flag set (`test esi,0x10000000`, `0x168874a`), the
     exact path receives precision `[fmt+0x16]`.
   - **Trimming.** After the call, `0x44a61d0` drops trailing `0` bytes until a non-`0`
     byte or a final `.0`, and keeps that `.0`. A one-byte `"0"` becomes empty. If the
     result is exactly `-0.0`, it allocates the new String `0.0` and frees the
     formatted one.
6. **Not WireQty, not ryu.** The direct, tail and slot callees of `0x2ed8740`,
   `0x2ebf720`, `0x2ed8f80`, `0x2ec33e0`, `0x2ed89f0`, `0x2ebfd30`, `0x2ec4170`,
   `0x2edf980`, `0x44a61d0` and `0x1688740` are recorded in `records.json` under
   `chain_callees`. `0x41c57f0` is not among them. Every
   binary64 written by the state object goes through step 4.

## Implementation and comparison

No crate changes. `0x44a61d0` was interpreted from its entry (`tools/x86_115.py`) on 24
formatter outputs. The hook on `format_inner` requires template `0x459898`,
argument function `0x1688740` and the caller's binary64 bits, then returns the chosen
string. All 24 results equal `trim()` in `verify.py`, an independent reading of
`0x44a6215..0x44a62c4`. Examples: `1.5000000000 -> 1.5`, `2.0000000000 -> 2.0`,
`100000.0000000000 -> 100000.0`, `0.0000000001` unchanged, `-0.0000000000 -> 0.0`
(one 3-byte allocation, the 13-byte buffer freed), `NaN`/`inf`/`-inf` unchanged.
`0`, `10` and `100` become empty, `1` and `1`. `{:.10}` cannot produce those
three.

Four byte patches of `0x44a61d0` are negative controls. Each must change at least
one result: `.0` stop never matches, 8 changed; `-0.0` kept, 3; trim keyed on `1`, 16;
the length test after a `.0` stop moved to 5, 3. The other length test, at
`0x44a6259`, guards the non-`.0` exits. A string ending in a byte other than `0`
cannot equal `-0.0`, so that test can never succeed and is not used as a control.

Existing models of this formatter use `format!("{value:.10}")` with the same
trimming. The comment in the `RE-012-i3929-l4-snapshot-file` table marks this as
inferred. They are `src/info-api/src/response.rs` `wire_amount`,
`src/hl-node/src/l4_snapshot.rs` `decimal`,
`src/node115-position-integer/clearinghouse_json.rs` `amount` and
`src/node115-asset-metadata-encoder/src/lib.rs` `fee_text`. This packet gives the
template, the Display argument and the trimming a target binding. It did not run
those crates.

## Results and limitations

- The quantities `sz`, `executedSz`, `executedNtl`, `stopPx` and `trigger.px` of a
  `twapStates` entry are binary64 values. They are written as quoted `{:.10}` Display text with trailing
  zeros trimmed (one kept after the point), and negative zero becomes `0.0`. The
  same writer, `0x2ebfd30`, serves the parent's `totalVaultEquity` and `cumLedger`.
  WireQty `0x41c57f0` and ryu are not on this path.
- The rounding of the exact mode is that of the 1.95.0 `core` sources the target was
  built from. Only the 52-byte Display entry was compared. The target's
  `format_inner` (408 bytes) differs in size from the sysroot copy (422 bytes),
  so it was compiled again with the program. The exact-mode bodies were not compared.
- The map at `+0x1c8` is identified with `0x2b7d0a0`'s merged map by layout agreement,
  not by a traced call route. Map B's source (`0x23792e0`) and the drop of a value
  displaced by `0x2dc6610` were not followed beyond the free of its String at
  `+0x10`/`+0x18`.
- Next: interpret `0x167bc20` and its flt2dec callees from their entries to bind the
  exact-mode rounding (ties) on the target. Or trace map B's iterator from
  `0x23792e0`.
