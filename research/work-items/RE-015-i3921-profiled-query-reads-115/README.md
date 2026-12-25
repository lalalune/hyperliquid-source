# RE-015 #3921: Three profiled read closures of info queries by user, and three open ones

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Three complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet. Three more were
tried and are **not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a55500 | 0x2a55b19 | 1,561 | 1,387 | equal outside 44 bound fields, unwind program and exception table equal |
| 0x2a50320 | 0x2a5092b | 1,547 | 1,375 | the same |
| 0x2a430d0 | 0x2a436d4 | 1,540 | 1,366 | the same |
| 0x2a59e90 | 0x2a5a488 | 1,528 | - | open: 1,535 bytes built |
| 0x2a41e60 | 0x2a4255f | 1,791 | - | open: 1,836 bytes built |
| 0x2a41780 | 0x2a41e59 | 1,753 | - | open: 1,449 bytes built |

"Raw equal" counts the bytes that agree without any masking; every byte that differs lies in a relocation field. `records.json` lists every field.

## Observations

Each function is the closure that the profiled lock runs inside an outer lock scope. The lock part is the one described in
RE-012-node115-dex-named-reads and RE-012-node115-user-query-reads.

| Function | Reader and its arguments | Reply |
|---|---|---|
| 0x2a55500 | 0x2b7cdb0 (reply, chain, copy of the user) | 21 bytes through RDI, copied as 16 bytes and 8 bytes at +0xd |
| 0x2a50320 | 0x2a8a600 (chain, copy of the user) returns a row; byte +0x3c is tested | byte: see below |
| 0x2a430d0 | the same reader and byte | byte: see below |
| 0x2a59e90 | none: the 8-byte state at lock+0x6b0 is a counted pointer, cloned with an overflow trap | pointer |
| 0x2a41e60 | 0x297b000 (reply, pointer into the closure's own slot, chain) | 0x120 bytes, four plain vectors at +0x40, +0x58, +0x70 and +0x88 |
| 0x2a41780 | 0x273bd20 (destination, chain, string pointer, length, flag) | none |

- The chain is the box at lock+0xb00. In the first three functions the 20-byte user is copied at the entry and again before each reader call.
- 0x2a50320: byte +0x3c equal to 4 gives 1 when chain+0x7b8 is set, else 3. Otherwise 1 when chain+0x7b9 is set, else 0, 1, 2 or 4 for the byte values 0 to 3.
- 0x2a430d0: byte +0x3c equal to 4, or chain+0x7b9 set, gives 0. Otherwise 2, 0, 1 or 0 for the byte values 0 to 3.
- 0x2a59e90 has its enabling byte at lock+0x6b8. The last release goes through slot 0x64e5f88 to 0x2ee4040.
- 0x2a41780 owns a 0x40-byte request (string at +0, enum with an optional string at +0x18, flag at +0x38) and frees the first string after the read.

## Source shape that decides the bytes

- Acquisition, both clock reads and the sampling are inlined always. The part under the guard (`Lock::under`) is only `#[inline]`, so it is simplified alone
  before it is inlined. The closure's slot then keeps its lifetime marks and ends right after the measurement.
- The copy of the call site is declared before the closure's slot.
- In 0x2a50320 the results equal to 1 leave through one shared `return 1`. The same table written as a single `match` gives 1,523 bytes.

Other shapes that were built (bytes; none equal):

| Function | One whole helper, `#[inline]` | The same, always inlined | Measurement and report split, always inlined | Measurement as a standalone helper | Part under the guard standalone (used here) |
|---|---:|---:|---:|---:|---:|
| 0x2a55500 | 1,571 | 1,561 (18 fixed bytes differ) | 1,561 (18 differ) | 1,621 | **1,561 equal** |
| 0x2a50320, shared return | 1,552 | 1,552 | not recorded | not recorded | **1,547 equal** |
| 0x2a430d0 | 1,533 | 1,533 | 1,533 | 1,625 | **1,540 equal** |
| 0x2a59e90 | 1,535 | 1,535 | 1,535 | 1,535 | 1,535 |
| 0x2a41e60 | 1,820 | 1,820 | 1,820 | 1,836 | 1,836 |
| 0x2a41780 | 1,869 | not recorded | 1,888 | not recorded | 1,449 |

For 0x2a41e60 a reader placeholder instantiated in the lock's own module gave 1,732 to 1,797 bytes over eleven shapes, none equal.

## Open closures

`near.py` rebuilds the harness and prints size, instruction count and differing instruction runs. Its output is in `offline.log`.

- 0x2a59e90: 32 runs. The node keeps the returned pointer in a register across the recording and the report; the harness reloads it from its stack slot.
  The two time slots are also exchanged.
- 0x2a41e60: 40 runs. The node passes the reader a pointer into the captured closure, stored at rsp+0x80 before the first clock read, and makes no further copy
  of the user. The harness copies the user before each call.
- 0x2a41780: 51 runs. The frame is 0x138 bytes in the node and 0x88 in the harness.

## Inferences

All names, and the reading of byte +0x3c as an optional four-valued abstraction with chain defaults at +0x7b8 and +0x7b9. The reply of 0x2a55500 is modeled as a
four-way enum with two 20-byte payloads; only its size, copy and lack of a release are observed. One compiled body can fit several types.

## Unknowns and placeholders

- The harness bodies of `role` (0x2b7cdb0), `account` (0x2a8a600), `sampler::sample_one_in` (0x1562120) and `sampler::record` (0x4771f70) are placeholders. They are
  tied to the node only by their place in the caller. This packet does not match them. 0x2b7cdb0, 0x297b000 and 0x273bd20 have no entry of their own
  in `research/byte-windows/` at base `e1e1e73a33`; 0x2a8a600 has one.
- The outer lock scopes and the vtables of the lazy report are not claimed.
- Only 16 codegen units were built; other unit counts were not tried for this packet.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
python3 -B research/work-items/RE-015-i3921-profiled-query-reads-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-profiled-query-reads-115/near.py
```

`verify.py` alone replays the stored bodies. The build is offline and uses the vendored crates in `src/`; `HLM_TARGET` moves the build folder. The controls corrupt
a stored body, a field, a binding, the unwind program or the exception table, and each must be rejected.
