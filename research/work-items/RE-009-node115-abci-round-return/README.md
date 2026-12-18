# RE-009 #3923 · Three vectors returned to the ABCI block worker

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5efde8b618558fc1aaa03dd695c173b6735c2617. All addresses are ELF VAs.
What is live when the wrapper at 0x22ed900 unwinds after the producer call?

## Evidence

- In [0x2c71eb0,0x2c74a69) the destination saved at 0x2c71ecc is
  reloaded at 0x2c74486. The return stores read three 24-byte groups
  from rsp+0x1b0, rsp+0x110 and rsp+0x30. They fill offsets 0, 24 and 48.
- In [0x22ed900,0x22ee14d) the call at 0x22ede0b supplies rsp+0x68.
  The call-site table at 0x20c0e4 sends failure of this call to 0x22ee0b1,
  bypassing destruction of the result. Later calls at 0x22ede51 and
  0x22ee028 land at 0x22ee099. Calls at 0x22edf68 and 0x22ee068
  land at 0x22ee073 and handle a separate allocation first. Both routes
  reach the call at 0x22ee0a5 with rsp+0x68. Normal return instead
  copies 72 bytes to the saved destination at 0x22edf95..0x22edfd6.
- In [0x2d23610,0x2d2561c) the call at 0x2d242fd supplies rsp+0x1a0.
  At 0x2d24f48..0x2d24f84 that region moves to output offsets
  [0x30,0x78). The cleanup at 0x2d255ba passes this stack address
  to the [other round drop](../RE-009-node115-abci-history-split-off/README.md)
  at 0x2dfa610. These are selected instruction and exception paths.
  Aliasing across arbitrary intervening calls remains unproved.

## Implementation and comparison

[returned.rs](returned.rs) composes the MIT
[outcome probe](../RE-009-node115-abci-round-outcome-map/probe/outcomes.rs)
and [two-map row](../RE-009-node115-abci-round-map-cleanup/pair.rs).
The script renames that row Side and keeps its L1Map implementation.
It compiles the assembled Rust twice in fresh directories. No node,
visor or probe is executed. Graph edges follow exact object symbols.
The four functions below are complete STT_FUNCs against complete FDEs.

| Role | Start | Raw | Equal outside RELA | Placed fields | LSDA bytes |
| --- | --- | --- | --- | --- | --- |
| Returned | 0x230c150 | 207/253 | 201/201 | 13 | 44 |
| Pair | 0x230c350 | 48/60 | 44/44 | 4 | 12 |
| Vec of Side | 0x22ffff0 | 148/172 | 148/148 | 6 | 28 |
| Outcome | 0x230f410 | 362/381 | 361/361 | 5 | unchecked |

Only [0x230c150,0x230c24d) is new, allocated to abci as rust-core.
One of 154 equal-size FDEs matches. No new first-party credit.
The masks cover four-byte PLT32 and GOTPCREL fields and one PC32
reference to 0x5ea650, all with addend -4. Each placed body equals the
target. All 13 signed jump-table entries land on the predicted instruction
boundaries. The first three rows match FDE instructions excluding trailing
zero padding and the indicated LSDA bytes. The panic and deallocator
slots resolve to 0x1680cab and 0x635de30. The resume PLT binds
_Unwind_Resume. See [raw records](compiled.json) and [offline log](offline.log).
body.bin holds only the new unplaced compiler body.

The first vector advances 304 bytes per element, with a potentially
unwinding 240-byte head and a 64-byte outcome. Zero length skips the
loop. Nonzero capacity still frees capacity times 304. On head failure
the current outcome drops before the remaining pairs and allocation.
Both trailing vectors call 0x22ffff0, stepping 104 bytes. The second
still drops on failure of the first. This constrains layout and ownership.
Shared code cannot distinguish two different element types with equal drops.

## Controls and limits

Opcode and each displacement mutation fail placement for the first three
rows. A 360-byte executed row instead of 304 yields the same parent length
but only 196/201 outside RELA. Changing Side to 112 bytes leaves the
parent unchanged and breaks its vector helper at 144/148. The joint
build emits 411 bytes for Side at 0x22fc4b0 against 248. The separate
two-map packet matches this helper with another profile. The head at
0x2309b80 remains opaque. Allocator and panic runtime bodies, CIE
identity, full producer semantics and whole-program layout remain open.
No gate change. Next trace the producer's individual pushes to distinguish
the trailing vector roles.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 (59807616e, LLVM 22.1.2). Direct object builds use the flags in
offline.log and reuse the pending-receipts placement and frame checker.

```sh
D=research/work-items/RE-009-node115-abci-round-return
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay18.log
cmp "$D/offline.log" work/replay18.log
python3 -B -m unittest tests/test_abci_round_outcome_map_115.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
