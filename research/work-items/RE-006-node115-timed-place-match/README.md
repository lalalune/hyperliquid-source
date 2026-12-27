# RE-006-node115-timed-place-match: do the six timed order placement copies rebuild completely?

- Component: `exchange` (window owner); from issue #3919, orderbook packets of #3915
- Target: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, boundaries and destinations; inference for names, types and meanings.
- Static comparison only. Neither the node nor the compiled Rust was run. No gate is requested.

## Result

Yes. All six complete FDEs, 10,941 bytes, have no differences outside relocated fields.

| Node function | Bytes | Source | Raw equal | Relocated | Other differences before | Now |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| `0x55f8b70` | 1,813 | `spot.rs`, ExL | 1,707 | 132 | 60 | 0 |
| `0x55f9290` | 1,813 | `spot.rs`, ExM | 1,707 | 132 | 60 | 0 |
| `0x2c6b3b0` | 1,813 | `spot.rs`, ExM | 1,687 | 132 | 60 | 0 |
| `0x55f7e00` | 1,834 | `perp.rs`, ExL | 1,720 | 140 | 116 | 0 |
| `0x55f7090` | 1,834 | `perp.rs`, ExM | 1,720 | 140 | 116 | 0 |
| `0x2c6a640` | 1,834 | `perp.rs`, ExM | 1,699 | 140 | 116 | 0 |

The six windows were already registered as unmatched candidates of equal length. They keep their ids and now point here.

## Prior work

The recovered function, its types and the build are from
[timed-spot-place-aligned](../RE-006-node115-orderbook-p03-timed-spot-place-aligned/README.md),
[timed-perp-place-55f7e00-v3](../RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v3/README.md) and
[timed-perp-place-exm](../RE-006-node115-orderbook-p03-timed-perp-place-exm/README.md). They left one or two store pairs in
another order. `spot.rs` and `perp.rs` are their `timed.rs` with only the lines marked `CHANGED` different.

## What closed the differences

1. **Origin (all six).** The node stores `t` (offset 0x58 of the origin) before it loads `u` (offset 0x50). A struct
   literal loads both first. That also moved the last word of the 56-byte `extra` copy. The source now writes `u` after
   the rest of the origin.
2. **Request (perp).** The node stores the asset pointer `ak` in the request before it copies the order. The source now
   fills the request in place in that order, passes it by pointer, and ends its scope at the call. If it lives longer,
   its stack slot is not shared and the function has 1,810 bytes.

Both are **build devices**: they reproduce the store order. The raw pointer writes are not claimed as node source. The
node may reach the same order through types or helper functions that are not known.

Each change is needed. `verify.py --rebuild` undoes them one at a time: 60 differences (spot, change 1), 56 (perp,
change 1) and 60 (perp, `order` before `ak`).

## Relocated fields

`records.json` has the node address each field refers to. Within the six copies, each of the nine external symbols
(allocator, unwinder, panics, `Timespec`, sampler) has one address of its own. The local callees and constants are
listed but not proven: placeholders stand in for them.

## Reproduce

From the repository root, with rustc 1.95.0, its `x86_64-unknown-linux-gnu` library, and Python 3.10 or later:

```sh
python3 -B research/work-items/RE-006-node115-timed-place-match/verify.py --rebuild
python3 -B -m unittest tests.test_exchange_timed_place_match_115 -v
(cd research/work-items/RE-006-node115-timed-place-match && sha256sum -c MANIFEST.sha256)
```

Observed output on Linux x86-64: [offline.log](offline.log).

## Limits

Callees, unwind records and exception tables are not compared. Behaviour is not tested. The function's meaning is as
described in the earlier packets and gets no new evidence here.
