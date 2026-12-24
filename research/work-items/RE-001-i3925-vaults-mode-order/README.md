# RE-001 #3925: mode-priced order handler `0x55983f0`, `0x559c260` and `0x2c3e8b0`

- Target: node #115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: `vaults` (issue #3925) for `0x55983f0`, which is on its list of uncovered FDEs. The two other instances
  are registered under `exchange`; that ownership is inferred from their neighbours and callers, not proven.
- Windows: three complete `.eh_frame` FDEs (1,272 B each) in `research/byte-windows/vaults-3925-dec24.json`.
- Result: each rebuilt post-ThinLTO function has the FDE length and is **equal outside its relocation fields**
  (raw-equal 1,244, 1,244 and 1,236 of 1,272 B; 257 instructions each, all in sequence).

## Prior work

`RE-008-blp-mode-call-115` described the mode argument and the result tags of the related function `0x5609fb0`.
`RE-006-node115-innermost-records` found the park and restore of the record at `[rsp+0x1d0]` in these three clones.
`RE-010-i3912-user-outcome-vault-lookup` identified the ring search `0x57f8ff0`.

## Reconstruction (`harness/l/src/body.rs`)

```rust
counted(ex, |ex| {                                             // counter at +0x58
    if limit == Some(0) { return Ok(()); }                     // tag 0x1a2
    let special = ex.rows.get(&user).map_or(false, |r| r.kind == 1);
    let px = price(mode, &PxCtx { tables, user, asset });      // 0x57cbe30
    let matched = take(books, Taker { time, user, asset, px, limit, special, tables, other, zero: 0 })?;  // 0xf1 + byte
    let Some((fill, totals)) = matched else { return Err(L1Err::NoMatch) };                               // 0xf2
    if totals.total == 0 { return Err(L1Err::NoMatch); }       // drops the fill
    if settle(ex, user, asset, mode, (fill, totals), true).is_err() { return Err(L1Err::Match(Small::A12)); }  // 0xf1, 0x0c
    Ok(())
})
```

`l` and `l2` compile the same body for two state layouts.

| Finding | #115 evidence (`0x55983f0`) |
| --- | --- |
| `0x559c260` differs only in the rows offset (`+0x1588`, not `+0xa18`), the settle callee and other relocations; `0x2c3e8b0` only in relocations | one source body matches all three |
| `rows` is a sorted ring or a B-tree, told apart by the capacity niche | `neg`/`jno` at `0x559847f`, `0x559848c` |
| The price has a tag with at least three values: a two-word value without one is laid out after the references (control 2) | stored at `+0x10` of the argument, before the references |
| The row lookup is a separate function until ThinLTO. With `#[inline]` the B-tree path is placed after the ring path and the register choice changes (control 1) | mode in `ebp`, limit tag in `rbx` |
| Success of settle is byte `0x11`; its error is dropped and replaced by `0xf1`, `0x0c` | `0x55987b6`, `0x5598850` |

### Inferred, not observed

- All names, including `special`, `price`, `take` and `settle`, and the meaning of the flag and the zero field.
- The exact number of price variants, and the order of the `match` arms in the lookup (control 5 has no effect).
- Codegen-unit placement (16 units; 1 unit does not match, control 4). `boundary`, `weight` and `other` give stand-ins
  their size, linkage and callers. They are harness devices, not recovered code.

### Not reconstructed

- Every callee is a stand-in and only its call shape is compared: the ring search, the price, the match and settle.
  The B-tree iterator step `0x51e06d0`/`0x2444fa0` also differs from the one built here (958 B against 938 B).
  `census.json` lists each callee with its size in #115.

## Reproduce

From the repository root, rustc 1.95.0, offline, 0 registry packages, std only. No jemalloc is linked and nothing is run.

```sh
P=research/work-items/RE-001-i3925-vaults-mode-order
sh $P/rebuild.sh work/mo-target          # new empty directory
python3 -B $P/packet.py --packet $P --verify
(cd $P && sha256sum -c MANIFEST.sha256)
```

`packet.py` is unchanged from `RE-001-i3925-vaults-create-vault`. `offline.log` has the output of these commands and
five controls: four break the match, one does not and is kept as a negative result. No runtime behaviour is claimed.
