# RE-004 p02g: orderbook OrderCore, TriggerOrder and TrailingStopOrder pretty-JSON serializers (node #115), complete-FDE matches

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
  every window is accepted on its own key literals as the type its spec names; the result lines are in `offline.log`.
- Relocated operands are listed in `offline.log`; key literals agree (for example `a`, `b`, `c`, `r` in
  `0x5a1f310`), and the `c` field of TrailingStopOrder calls `0x5196660`, the OrderCore window here.
- The RE-002 packet itself is unchanged; its registered windows do not include any OrderCore-bearing type.

## Reproduce

```
python3 research/work-items/RE-004-i3908-p02g-order-core-pretty/census.py --verify --rebuild
python3 research/work-items/RE-004-i3908-p02g-order-core-pretty/census.py --operands
```
