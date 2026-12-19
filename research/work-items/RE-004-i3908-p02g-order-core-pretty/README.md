# RE-004 p02g: orderbook OrderCore, TriggerOrder and TrailingStopOrder pretty-JSON serializers and 55 more trading-state serializer functions (node #115), complete-FDE matches

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 3908 (assets part p02 allocation:
0x5a1f310 and 0x5a1fda0). The windows are registered under `orderbook`, the component RE-002 gives these book types.

## Result

| Type | FDEs | Bytes each | Raw equal |
| --- | --- | ---: | ---: |
| `OrderCore<M>` | `0x449b200`, `0x449b660`, `0x5196200`, `0x5196660` | 1118 | 1000, 1000, 996, 996 |
| `TriggerOrder<M>` | `0x449ca10`, `0x449d400`, `0x5a23e00`, `0x5a24b40` | 748 | 670, 670, 675, 676 |
| `TrailingStopOrder<M>` | `0x5a1f310`, `0x5a1fda0` | 852 | 757, 757 |

10 functions, 9,168 bytes, 8,197 raw-equal, 0 differences outside relocation fields (`offline.log`:
`census.py --verify --rebuild`, then `--operands`). None of the ten extents overlapped a registered window.

## Source and the one change

`harness/` is a copy of the `RE-002-node115-trading-state-encoders` harness (type names, keys and field order
come from that packet and its RE-010 decoder origin) with one change in `l/src/book.rs`:
`OrderCore::sz` (key `S`) is `Option<M::Sz>` instead of `M::Sz`. Built at the default 16 codegen units.

Why (target bytes): the target OrderCore serializer `0x5196660` reads its fields 0x10 bytes further than the
RE-002 build for every field after `S`, tests `S` with `cmp dword [rbx], 1` (an Option tag), and serializes it
with `0x50813d0`, which writes `null` when the tag byte is 0 and otherwise formats the u64 at `+8` with itoa.
With the plain `Sz` field the RE-002 harness compiles TrailingStopOrder at 852 bytes but with four
displacement bytes off by 8 (`a`, `b` at `+0xc8`/`+0xd0` and `r` at `+0xb8` in the target); with `Option<M::Sz>`
all ten bodies are equal outside relocations.

## Observations and limits

- Formatter: serde_json `PrettyFormatter` (indent counter at serializer `+0x18`, `has_value` at `+0x20`, `": "`
  written as `0x203a`). Callers of the TrailingStopOrder pair are the RE-002 `UntriggeredOrder` encoders
  `0x5918650` and `0x5918c50` (branch key `t`).
- The compiled PerpMarket and SpotMarket instances give the same body, so a window does not say which market it
  is; the label names both. Copies that differ only in callees (writer type) are not told apart either.
- `--rebuild` also runs a string-literal check (the RE-010 action-serializer search, `literals()` in `census.py`):
  every window is accepted by that search as the function its spec names; the basis of each (its own literals,
  code-only, or called from an accepted caller) is printed in `offline.log`.
- Relocated operands are listed in `offline.log`; key literals agree (for example `a`, `b`, `c`, `r` in
  `0x5a1f310`), and the `c` field of TrailingStopOrder calls `0x5196660`, the OrderCore window here.
- The RE-002 packet itself is unchanged; its registered windows do not include any OrderCore-bearing type.

## Extension (2026-12-18): 55 more functions from the same build

The same harness build (unchanged sources) compiles 66 further functions that had no compiled window on main; 55 are registered here (0x2292b00 and 0x44f83e0, both foundation vendored-crates, were registered by other packets from their own builds and dropped on 2026-12-22; 0x260e390, 0x2ce87b0, 0x37bcc50, 0x44f69e0, 0x520cc50, 0x5aafa90 in vendored-p18-book-order-rmp-fields, dropped on 2026-12-22, were registered by other packets from their own builds; 0x259ecf0, 0x4650340, 0x5086fa0 in dep-vendored-crates-p11, dropped on 2026-12-22, were registered by other packets from their own builds).
Every one passes the RE-010 search: bytes equal to the whole node #115 FDE outside relocation fields, every
relocated operand compatible with the target (strings and data compared), and acceptance on its own key
literals (24), on code alone (37), or as the direct callee of an accepted function (5) (counts for the original 66). `census.py --verify`
gives 65 functions, 49,395 bytes, 45,484 raw-equal, 0 differences outside relocation fields.

| Component (dependency) | Functions | Bytes |
| --- | ---: | ---: |
| foundation (vendored-crates) | 22 | 13,263 |
| foundation (rust-core) | 4 | 2,406 |
| foundation (rust-alloc) | 2 | 2,326 |
| assets | 5 | 3,658 |
| dex-registry | 9 | 9,075 |
| exchange | 3 | 1,828 |
| orderbook | 6 | 5,086 |
| staking | 3 | 2,067 |
| consensus | 1 | 518 |
| total | 55 | 40,227 |

- Attribution: `Serialize for <Type>` bodies take the component that
  `research/work-items/RE-002-node115-trading-state-encoders/components.json` gives the type. serde, serde_json and
  rmp_serde generics (`serialize_field`, `serialize_entry`, `collect_seq`, tuple and `BTreeSet` impls) carry the
  `vendored-crates` dependency tag; `Iterator::try_fold` is `rust-core`, `VecDeque::eq` is `rust-alloc`. Their type
  arguments are not established, and the labels say so. Only the `assets` type serializers (ReferenceOracleKey,
  ReferenceOracleConfig, OracleKindMap) are first-party assets work.
- Identical bodies serve several types or writer types; a label names the type the search accepted, which for
  code-only matches does not exclude another type with the same body.
- 29 of these extents were registered on main only as automatic copies (`node115-xcopy-*` in
  `research/byte-windows/exact-copies.json`, `node115-dcopy-*` in `exact-copies-differing-callees.json`); this
  commit removes those copy entries in favour of the compiled windows here.
- Left out: extents that other packets registered from their own builds while this one was prepared (0x2bbf0d0, 0x2bbf710, 0x2ce6c30, 0x2d17ac0, 0x2d2c020, 0x2ebcec0, 0x2ebd0a0, 0x2ec7570, 0x2ec9fe0, 0x2eca450, 0x369ee90, 0x369f3d0, 0x37bc540, 0x38b7ea0, 0x506af10, 0x517f6d0, 0x5a0aa60, 0x5a0b0a0, 0x5a0fea0 and 0x5ab0170 in RE-002-node115-part-vendored-crates-14-state-encoders, dropped on 2026-12-19; 0x2e470c0, 0x2e476e0, 0x2e47800, 0x2e479a0, 0x2e49310, 0x3919330, 0x3919be0, 0x3919d80, 0x391a550, 0x391b660, 0x520a530, 0x520a6d0, 0x520bba0, 0x520bd40 and 0x520cb30 in RE-001 orfield windows (fp-risk shard), dropped on 2026-12-19; 0x282f070, 0x282fd60, 0x5b689c0, 0x5b6b390, 0x2830600, 0x5b6b7b0, 0x27576e0, 0x3bf2570 and 0x518b110 in abci-p01 packets; 0x25a9df0, 0x25b1e40, 0x2ec0710 and 0x4657950 in RE-002-node115-p11-json-u8-newtype; 0x2baef20 and 0x3bf0420 in RE-001-node115-priority-gm; 0x2c6de30 in RE-010-i3919-exchange-ctr-writer; 0x51778e0 in RE-001-node115-annotation-pretty; 0x2292b00 in foundation-referral-stats-pair and 0x44f83e0 in foundation-tif-option-field, dropped on 2026-12-22), and
  `0x26a1db0` (`defaults::is_default`, a generic whose type argument is not established).
- The spec rows name the full compiled symbol, so `--rebuild` checks that the search accepts each window as exactly
  that function.

## Reproduce

```
python3 research/work-items/RE-004-i3908-p02g-order-core-pretty/census.py --verify --rebuild
python3 research/work-items/RE-004-i3908-p02g-order-core-pretty/census.py --operands
```
