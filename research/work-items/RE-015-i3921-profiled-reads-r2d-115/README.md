# RE-015 #3921: Three profiled read closures (fee summary, request write, staked amounts), and two open ones

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Three complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet. Two more were
tried and are **not** matched. 0x2a41e60 and 0x2a41780 were open in RE-015-i3921-profiled-query-reads-115.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a41e60 | 0x2a4255f | 1,791 | 1,567 | equal outside 56 bound fields, unwind program and exception table equal |
| 0x2a41780 | 0x2a41e59 | 1,753 | 1,565 | the same, 47 fields |
| 0x2a5a490 | 0x2a5ac45 | 1,973 | 1,734 | the same, 60 fields |
| 0x2a59e90 | 0x2a5a488 | 1,528 | - | open: 1,535 bytes built |
| 0x2a5b8c0 | 0x2a5c2dc | 2,588 | - | open: 2,513 bytes built |

"Raw equal" counts the bytes that agree without any masking; every byte that differs lies in a relocation field. `records.json` lists every field.

## Observations

Each function is the closure that the profiled lock runs inside an outer lock scope. The lock part is the one described in RE-012-node115-dex-named-reads
and RE-012-node115-user-query-reads. The chain is the box at lock+0xb00.

| Function | What the read does | Cleanups besides the guard |
|---|---|---|
| 0x2a41e60 | calls 0x297b000 (reply, pointer to the user in the closure's own slot, chain); reply of 0x120 bytes | 0x29e7300, 0x29eeca0, 0x29e2640 |
| 0x2a41780 | calls 0x273bd20 (destination, chain, string pointer, length, flag), then frees the first string of the captured 0x40-byte request | 0x29ec020 |
| 0x2a5a490 | see below; reply of 0x20 bytes | none |
| 0x2a5b8c0 | see below; reply of 0x50 bytes | 0x29e8250, 0x29f13e0, 0x29e3e60, 0x2ac7ee0 |

- 0x2a5a490: when the dword at chain+0x80 is not 1, the reply is zero. Otherwise the index at chain+0x88 is loaded, 0x3c3ae00 is called with chain+0x18f8 and a copy of
  the user, and the index is checked against the length at chain+0xb8 (failure location `l1/src/spot_meta.rs`:119:33). Rows are 0x158 bytes. The byte at row+0x49 selects one of 256
  doubles at 0x7cab68, each ten times the one before. Three unsigned words of the result are divided by it; the fourth is copied.
- 0x2a5b8c0: 12 bytes at chain+0x60 are copied. A 0x48-byte iterator is built from chain+0x90, the user, the range from 0 to the length at chain+0xb8, chain+0x90, the chain and chain+0x4b38,
  and passed to 0x2379dc0, which returns 24 bytes. When the dword at chain+0x4570 is not 2, 0x2f055b0 is called with chain+0x4570, chain+0x90 and the 12-byte copy.
- The release at 0x29ec020 frees the string at +0x18 before the one at +0.

## Source shape that decides the bytes

- Measurement and report form one `#[inline]` helper in 0x2a41e60 and 0x2a5a490, and two helpers in 0x2a41780. With two helpers 0x2a5a490 has the right length, but two
  instructions differ.
- 0x2a41e60: the reader placeholder must be visible to the compiler as only reading its pointer arguments. The node hands out the pointer into the captured closure and makes no further
  copy of the user. The three cleanups stay separate only when a part of the reply is released in another module (`Schedule`).
- 0x2a41780: the whole request is moved out of the closure before the call. In `Request` the destination is declared before the name; the compiler still places the name at +0. That order
  makes the release equal to 0x29ec020.
- 0x2a5a490: the result is destructured, and the row is looked up once before three calls of one conversion method. With the conversion written out in the closure two of the constants load in another
  order. With a scale computed before the three divisions the function is 11 bytes longer. The user is copied for the call.

## Open closures

`near.py` rebuilds the harness and prints size, instruction count and differing instruction runs. Its output is in `offline.log`.

- 0x2a59e90: 32 runs. The node keeps the returned pointer in r12 across the recording and the report; the harness reloads it from its stack slot. The slots of the two clock reads are also
  exchanged. About 80 arrangements of the helpers and several pointee and owner types were built; none was equal.
- 0x2a5b8c0: 69 runs. Three differences explain most of them; the stack offsets follow.
  1. The node copies the user into the iterator after it has read the length; the harness copies it first.
  2. The node copies the collected vector to a second slot, which the unwind path releases. The harness has one slot.
  3. On the tracked path the node writes the reply twice from its parts; the harness reads it back from the first place.

  A pass trace of the harness build showed that LLVM's `MemCpyOptPass` removes the copies of points 1 and 2 when the read closure is simplified alone or right after it is inlined.
  Probes that are not part of this harness: with the body of the read written directly in the closure that owns the guard, point 1 is gone. With the collected vector also passed through `Vec::from`,
  2,587 bytes were built and the copy of point 2 appears. Point 3 stayed in every probe.

## Inferences

All names. The fee summary, the file-snapshot-like request and the staked amounts are read from the shapes and from the callees. The contents of the 0x158-byte rows other than the byte at +0x49, of the
0xd8-byte rows of 0x2a5b8c0 and of every opaque span are not known. One compiled body can fit several types.

## Unknowns and placeholders

- The harness bodies of `fees` (0x297b000), `write` (0x273bd20), `sampler::summary` (0x3c3ae00), `sampler::sample_one_in` (0x1562120) and `sampler::record` (0x4771f70) are placeholders. They are
  tied to the node only by their place in the caller. This packet does not match them.
- The harness builds bodies equal to 0x29e7300, 0x29eeca0, 0x29e2640 and 0x29ec020. They have entries in `research/byte-windows/` already and are not claimed again.
- The panic location in 0x2a5a490 is first-party. Only its kind is compared; the record keeps both file names and lines.
- The outer lock scopes and the vtables of the lazy report are not claimed.
- Only 16 codegen units were built for this packet.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2d-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2d-115/near.py
```

`verify.py` alone replays the stored bodies. The build is offline and uses the vendored crates in `src/`; `HLM_TARGET` moves the build folder. The controls corrupt
a stored body, a field, a binding, the unwind program or the exception table, and each must be rejected.
