# RE-004 p02f: consensus proposer observer cell initializer (node #115 0x5945030), complete-FDE match

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue 3908 (assets part p02 allocation). The window is registered under `consensus`: the
allocation was by address proximity only; the code belongs to the consensus validator set.

## Result

| FDE | Bytes | Raw equal | Relocation fields | Differences outside relocations |
| --- | ---: | ---: | ---: | ---: |
| `0x5945030..0x594509f` | 111 | 97 | 4 | 0 |

Numbers come from `windows.json` and `offline.log` (`census.py --verify --rebuild`, then
`--operands`). The window is new: no registered node #115 window overlapped it. The harness
was compiled from the source in `harness/` (rustc 1.95.0, thin LTO, jemalloc); the four relocation
fields are the name string, the 0.005 constant, the constructor GOT slot and memcpy, and
`--operands` shows each one resolving to the same object on both sides.

## Observations (target bytes)

- No direct callers. The only reference is a relocated value word at the start of the cell
  `0x64fdd20`; the cell is read by `0x595cb30` (Location `node/src/consensus/validator_set.rs:263:33`
  and std `sync/once.rs:219:20`) and its state word `+0x270` by `0x4d566f0`, `0x4d56a00`, `0x5ab7c60`.
- Calls the observer constructor through GOT slot `0x64e1020` (`0x1548bb0`) with `esi = 0`, the
  name `proposer` (`0x459ad0`, 8 bytes) and `xmm0 = 0.005`; the RE-008 observer catalogue lists
  this site as `0x594505b`.
- Then stores `1` at observer `+0x0` and `0.25` at `+0x8`, writes byte `0` at output `+0x0`
  and copies the 0x260-byte observer to output `+0x8`.

## Inferred

- The cell is a std `LazyLock<parking_lot::Mutex<Observer>>`; the function is the
  `FnOnce::call_once` shim of its non-capturing init closure (std once.rs Location on the users).
- `+0x0 / +0x8` read as `Option<f64>` set to `Some(0.25)`; the name of that field and the
  meaning of the constructor arguments are not known. The harness models the observer as an
  opaque 0x260-byte struct with an out-of-line constructor in its own crate; that model
  reproduces only this initializer, not the constructor.

## Reproduce

```
python3 research/work-items/RE-004-i3908-p02f-proposer-observer/census.py --verify --rebuild
python3 research/work-items/RE-004-i3908-p02f-proposer-observer/census.py --operands
```
