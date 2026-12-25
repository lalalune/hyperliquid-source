# RE-004: What does node #115's spot match loop store at fill `+0x284`?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `5d603be7c62291e970515992ef41ab420e839ec6` at packet start;
  review finding 1 (discriminant guard) fixed on main `c42fcaccaf`.
- Claim status: **observation** for the decoded instructions, the CFG, the frame def-use results
  and the controls below; **inference** for the names incoming (taker) order, resting (maker)
  order and side; assumptions A1-A3 are stated under Results.
- Scope included: every instruction of the three spot insert functions that build `0x288`-byte
  fills: the match loop `0x23f0a80..0x23f5453` and its twins `0x5905cf0..0x5909b21` and
  `0x590da50..0x5911881` (callers `0x22e9c23`, `0x5af3f1d` and `0x5af270d` in
  [the spot book-entry packet](../RE-010-node115-exchange-spot-book-entry/README.md)). Also
  their side-record builders `0x22efa60`, `0x50bd800` and `0x50be510` (CFG and frame copies),
  the special-address check `0x421a520..0x421a67b` and the first instructions of settlement
  `0x3c0c8b0`.
- Scope excluded: interpretation (nothing is run); the bodies of the other callees, including
  whether settlement `0x3c0c8b0` rewrites the fill; the producers `0x22f09c0`, `0x22f14e0`,
  `0x5b018a0`, `0x5b03040` and the processor `0x241a3c0`.

Coordinates are ELF virtual addresses; "frame X" is `rsp + X` in the loop's body, after its
prologue. An FDE range is an unwind extent, not a source boundary.

`RE-004-node115-fill-side-events-115` showed that perp fill `+0x274` is the incoming order's side
byte. It left open the spot fill marker at `+0x284`, which the spot writer `0x3c10000` and the
fee pass `0x3c0e500` compare with the side
([maker-lane packet](../RE-004-node115-volume-maker-lane-115/README.md)).
`RE-010-node115-exchange-spot-fill` calls `+0x284` the taker side, but its interpreter starts at
`0x23f1759` with that byte supplied by the fixture.

## Reproduce

From the repository root, with Python 3.12, capstone 5.0.7 and the pinned artifact:

```sh
python3 research/work-items/RE-004-node115-spot-fill-marker-115/verify.py
(cd research/work-items/RE-004-node115-spot-fill-marker-115 && sha256sum -c MANIFEST.sha256)
```

`verify.py` reads the ELF bytes and never executes the binary. It decodes with capstone and
checks every instruction boundary of the three insert FDEs against `tools/x86_115.py` (SHA-256
`9bcfa733...346a0f`). `flow.py` is the analysis. It takes about 25 s, mostly controls. Without `--write`,
`records.json` and `validation.txt` must equal the regenerated text. The one exception is the recorded digest of
`tools/x86_115.py`: it names the version that wrote the file, because the shared interpreter keeps gaining instructions.

## Evidence

### Method (`flow.py`)

- **CFG.** The 3,417 instructions form 580 blocks. Three indirect jumps read jump tables:
  `0x23f0f76` reads 5 entries at `0x5ec7ac`, and `0x23f1fd6`/`0x23f25e8` read 4 at `0x5ec7c0`.
  Entries are taken while they land on instruction starts in the FDE. Calls are assumed to
  return, which only adds paths. 39 blocks have no predecessor (landing pads). None of them
  reaches the uses below.
- **Frame.** `rsp` changes only in the prologue (6 pushes, `sub 0x1000`, `sub 0x4f8`) and in
  the single epilogue `0x23f1278..0x23f1289`. A forward dataflow tracks registers that hold a
  frame offset, the `memcpy` pointer (GLOB_DAT slot `0x64df508`) and constants. Writes through
  them are frame writes. No frame write uses an index register.
- **Write flags.** capstone 5.0.7 does not flag the memory destination of `movups m128, xmm`
  and `movq m64, xmm` as written. The first packet version took writes from that flag alone, so
  it missed 34 `movups` and 1 `movq` stores in `0x23f0a80`, 31 `movups` in each twin and 5-6 in
  each builder. `flow.writes_operand` now counts a memory first operand as written unless the
  instruction only reads it (`cmp`, `test`, `push`, `call`, `jmp`, `nop`, ...). verify.py records
  these gaps per function. Every result of the first version is unchanged with the added writes.
- **Copies.** 16 `memcpy` calls with frame source, destination and constant size are modelled
  as copies. The two calls of `0x22efa60` (`0x23f1d9f`, `0x23f1dbc`) are modelled as writing a
  `0x128`-byte record at their `rdi`.
- **Escapes.** A frame offset in an argument register at a call, or stored to memory, escapes.
- **Other functions.** For the twins and the builders, the prologue offsets and jump tables are
  found from the code: pushes, `sub rsp` and the stack probe, and a rip-relative `lea` up to 8
  instructions before a register `jmp`. On `0x23f0a80` both equal the pinned values above.
- **Tracing.** A value is followed back through its reaching definitions. A definition reaches
  a use if some path from it to the use executes no other writer of that byte or register.
  Each step needs every reaching definition to store the same source, and no writer-free path
  from entry. Calls write the caller-saved registers.

### The marker is the order's byte `+0xb2` (static, all paths)

The fill is built at frame `0x2b0`, so `+0x284` is frame `0x534`. Its only writers are
`0x23f1f0d` (`mov byte ptr [rsp + 0x534], bpl`) and the `memcpy` at `0x23f1ff4`, which copies
the fill back from frame `0x940`. That copy was made at `0x23f1f36`. The next section shows that
the byte the copy back carries is always the one `0x23f1f0d` stored. The stored byte traces back
as follows:

| Use | Reaching definition |
| --- | --- |
| `rbp` at `0x23f1f0d` | `0x23f184a` `movzx ebp, byte ptr [rsp + 0x714]` |
| frame `0x714` at `0x23f184a` | `0x23f1497` `mov byte ptr [rsp + 0x714], dl` |
| `rdx` at `0x23f1497` | `0x23f1492` `movzx edx, byte ptr [rsp + 0x50]` |
| frame `0x50` at `0x23f1492` | `0x23f0d00` `mov byte ptr [rsp + 0x50], dil` |
| `rdi` at `0x23f0d00` | `0x23f0c31` `movzx edi, byte ptr [rcx + 0xb2]` |
| `rcx` at `0x23f0c31` | `0x23f0b35` and `0x23f0c13`, both `mov rcx, qword ptr [rsp + 0x20]` |
| frame `0x20..0x27` at both | `0x23f0aee` `mov qword ptr [rsp + 0x20], rdx` |
| `rdx` at `0x23f0aee` | no writer: the third argument |

So every execution of `0x23f1f0d` stores byte `+0xb2` of the order in `rdx` at entry.

- **Frame `0x50`.** It has six writers (`0x23f0b9f`, `0x23f0d00`, `0x23f2fa6`, `0x23f403f`,
  `0x23f46dc`, `0x23f4977`). Only `0x23f0d00` reaches `0x23f1492`, and it dominates it. No
  frame pointer at or below `0x50` escapes. The second byte writer, `0x23f2fa6`
  (`mov byte ptr [rsp + 0x50], cl`, from frame `0xfc0` of a `0xb8`-byte copy), cannot reach
  `0x23f1492`.
- **Frame `0x714`.** Its only writer `0x23f1497` dominates `0x23f184a` and runs before the
  match loop (`0x23f184a` cannot reach `0x23f1497`), so every iteration reads the same staged
  byte unless a callee writes it. Only one call gets a pointer into the staged object at frame
  `0x700..0x714`
  (incoming user, then the side byte): `0x23f1861`, `rdi = rsp + 0x700`, slot `0x64e5ae8` →
  `0x421a520`. That function's 66 instructions contain no memory write and no call. The
  nearest lower escape is frame `0x6b0`, stored to memory at `0x23f1d85`.
- **`rbp`.** `0x23f184a` is the only `rbp` writer reaching `0x23f1f0d` and `0x23f1c18`.

### Only the marker stored at `0x23f1f0d` reaches settlement (static, all paths)

Review finding 1 (2026-12-17) showed that the first version did not establish this link. The
copy-out at `0x23f1f1a..0x23f1f36` (`memcpy(frame 0x940, frame 0x2b0, 0x2b8)`) has six
predecessors. Five of them (`0x23f17fd`, `0x23f1880`, `0x23f1946`, `0x23f1955`, `0x23f1b73`)
skip the marker store, and only `0x23f1f15` comes after it. So the path-insensitive reaching
definitions of frame `0x534` at `0x23f1f36` are `0x23f1f0d`, the previous pass's copy back
`0x23f1ff4` and a def-free path from entry. Fill word 0 is a discriminant that separates them:

| Step | Evidence (`guard` in records.json) |
| --- | --- |
| Word 0 at the copy-out | Its reaching definitions are exactly `0x23f17e6` `mov qword ptr [rsp + 0x2b0], 2` (no fill, stored on every iteration) and `0x23f1eae` `mov qword ptr [rsp + 0x2b0], r15`. No def-free path, all 8 bytes agree. |
| Store path | `0x23f1eae` runs only on the fall-through of `0x23f1e69` `cmp r15, 2` / `0x23f1e6d` `je 0x23f2c14`, so the stored word is not 2. `r15` is not written in between. It comes from `0x23f1e33` and traces to record 0 word 0 of `0x22efa60` (`0x23f1d9f`), which the builder sets to 1 on every return (`0x22efdd6` `mov qword ptr [rbx], 1`, the only store to `[rbx]`). |
| Marker | From `0x23f1eae` the only path to the copy-out runs `0x23f1f0d`, with no call and no other marker writer. |
| No-fill paths | No call between `0x23f17e6` and the copy-out gets a pointer into the copied `0x2b8` bytes, and no pointer into them is stored to memory anywhere. |
| Copy back | The block at `0x23f1fd8` has one predecessor, the `jne` at `0x23f1fc4` after `0x23f1fb8` `cmp rax, 2`. `rax` is `0x23f1f63` `mov rax, qword ptr [rsp + 0x940]`, which the copy-out alone defines. The copy back `memcpy(frame 0x2b0, frame 0x940, 0x288)` at `0x23f1ff4` therefore runs only when the copied word is not 2. |
| Uses | Frame `0xbc4` (the copied marker) at `0x23f1ff4` is defined by the copy-out alone, and the marker read `0x23f2006` by the copy back alone. The copy back dominates the marker read, the settlement call `0x23f2089` and the output copy `0x23f20a4`. |

So whenever the marker is read or the fill reaches settlement or the output, the last copy-out
copied a word other than 2. That word came from `0x23f1eae`, and `0x23f1f0d` ran after it on the
straight path to the copy-out. The twins have the same guard: `0x5906b12` stores 2,
`0x5907196` `cmp rbx, 2` / `0x590719a` `je` guard the store `0x59071de` (`rbx` from record 0
word 0 of `0x50bd800`, set to 1 at `0x50bdbd0`), the copy-out is `0x590725c`, and `0x59072c5`
`cmp rax, 2` / `0x59072ce` `jne` is the only way into the copy back `0x59072fb` (second twin
`+0x7d60`, builder `0x50be510`, word 0 at `0x50be8e0`). check() tests the relations, not only
the text: the no-fill value, both compare constants and the record's word 0 must agree, and each
branch must enter its block on "not equal".

### The same byte is the incoming order's side (static)

- **Book half.** `0x23f0dc4..0x23f0dde` compute `r12 = book + 0xa8 + 0x20 * (s ^ 1)` from the
  frame `0x50` byte s. The book is the second argument (`0x23f0aae`, `0x23f0b5b`, `0x23f0dd5`).
  The loop starts on the book half opposite to s.
- **Staged user.** `0x23f149e..0x23f14af` copy 20 bytes from `r13` to frame `0x700`. The side
  byte goes right after it, at `0x714`.
- **Participant pair.** At frame `0x250` the loop copies the staged user (`rcx = rsp + 0x700`,
  `0x23f1bbe`, the only `rcx` definition reaching `0x23f1bed`/`0x23f1c34`), then the resting
  order's user (`r14 = rbx + 0xf8`, `0x23f1852`, the only `r14` definition reaching
  `0x23f1c02`/`0x23f1c1d`). `test bpl, bpl` / `je` at `0x23f1c18`/`0x23f1c1b` then lay out the
  pair at frame `0xe0`:
  - for s = 0, [staged, resting] (`0x23f1c88..0x23f1ccd`);
  - otherwise [resting, staged] through frame `0xcb0` (`0x23f1c1d..0x23f1c86`).

  So `users[s]` is the staged (incoming) user. Context word 0 at frame `0x730` is `&users`
  (`0x23f1cdb`/`0x23f1ce3`).
- **Side records.** `0x22efa60(record, context, edx)` runs with `edx` 0 (`rdi` = frame `0x7f0`)
  and 1 (frame `0xf20`). It takes `users[edx]`: offset `edx ? 0x14 : 0` (`0x22efa7e..0x22efa95`).
  It stores that user at record `+0x100`/`+0x110` (`0x22efdc5`, `0x22efdd0`) and sets record
  word 0 = 1 (`0x22efdd6`). Inside the builder, the only frame writers reaching those stores are
  the copies of `users[edx]` (`0x22efa95` to frame `0x60`, `0x22efa8d` to `0x70`). One frame
  pointer escapes on a path to them: the 8-byte slot `0x58` (`0x22efe53..0x22efe7a`), passed
  inside an argument block to slot `0x64df9f0` → `0x5c87d50`. Under A1 that callee writes at
  most the slot, which ends below `0x60`. `0x22efb28` compares `edx` with byte `+0xd2` of context word 3.
  `RE-010-node115-exchange-spot-fill` reads that as the resting order's side, which
  makes record (1 - s) the maker's.
- **Fill users.** At `0x23f1f0d`, fill `+0x100` (frame `0x3b0`) traces through the copies
  `0x23f1e88`, `0x23f1e66`, `0x23f1e01` and `0x23f1de0` to record 0 `+0x100` (`0x23f1d9f`). Fill
  `+0x228` (frame `0x4d8`) traces through `0x23f1e88`, `0x23f1e66`, `0x23f1e01` and `0x23f1df3`
  to record 1 `+0x100` (`0x23f1dbc`).

Hence fill `+0x100 + 0x128 * marker` is the incoming order's user, and selector i equals the
marker exactly for the incoming side.

### What the loop does with the marker (static)

- **Paired conversion.** `0x23f2006`/`0x23f2016` pass `marker ^ 1` in `ecx` to slot `0x64e4ef8`
  → `0x3c479c0` (`0x23f2029`).
- **Settlement.** `0x23f2079`/`0x23f2089` pass the fill as `rdx` to slot `0x64e5b00` →
  `0x3c0c8b0`, which reads `+0x284` before its first call (`0x3c0c8e2`).
- **Output.** `0x23f208f..0x23f20a4` copy `0x288` bytes of the fill to frame `0x1270`.
  `0x23f25a6..0x23f25cb` append them to the vector whose pointer and length are at frame
  `0x160`/`0x168`.

### The twin insert functions (static)

`0x5905cf0` and `0x590da50` have the same shape. The second's code is the first's moved by
`0x7d60` bytes, and it calls the first's builder moved by `0xd10`. Every check below runs on both
twins. Addresses are given for `0x5905cf0`.

- **CFG and frame.** 2,874 instructions, 464 blocks and jump tables of 5, 4 and 4 entries.
  `rsp` changes only in the prologue and in one `add`/6 `pop`/`ret` epilogue. No frame write
  uses an index register. The fill is at frame `0x240`, so `+0x284` is frame `0x4c4`. Its only
  writers are `0x5907234` (`mov byte ptr [rsp + 0x4c4], al`) and the copy back at `0x59072fb`.
- **Chain.** Every step has one reaching definition and no writer-free path from entry:

  | Use | Reaching definition |
  | --- | --- |
  | `rax` at `0x5907234` | `0x590722c` `movzx eax, byte ptr [rsp + 0xe0]` |
  | frame `0xe0` | `0x59070c6` `mov byte ptr [rsp + 0xe0], r15b` (just after the first builder call) |
  | `r15` | `0x5906b74` `movzx r15d, byte ptr [rsp + 0x584]` |
  | frame `0x584` | `0x59067be` `mov byte ptr [rsp + 0x584], cl` |
  | `rcx` | `0x59067b9` `movzx ecx, byte ptr [rsp + 0x20]` |
  | frame `0x20` | `0x5906026` `mov byte ptr [rsp + 0x20], dil` |
  | `rdi` | `0x5905f46` `movzx edi, byte ptr [rcx + 0xb2]` |
  | `rcx` | `0x5905f3e` `mov rcx, qword ptr [rsp + 0x80]` |
  | frame `0x80..0x87` | `0x5905d41` `mov qword ptr [rsp + 0x80], rdx` |
  | `rdx` | no writer: the third argument |

  The side read `0x5906b74` dominates the store. The staging store `0x59067be` dominates the
  side read, and the side read cannot reach it.
- **Staged object and pair.** Frame `0x570..0x584` holds the staged user (`0x59067cd`,
  `0x59067dc`) and the side byte (`0x59067be`). Those are the only writers reaching the pair.
  The pair copies `rcx = rsp + 0x570` (`0x5906ede`) and the resting order's user
  `r12 = rbp + 0xf8` (`0x5906b7d`). Each is the only definition reaching its uses.
  `test r15b, r15b` / `je` at `0x5906f3a`/`0x5906f3d` then lay out the pair at frame `0x5a0`:
  - for s = 0, [staged, resting];
  - otherwise [resting, staged].

  Context word 0 at frame `0x6c0` is `&pair` (`0x5906ffa`/`0x5907002`).
- **Side records.** The builder `0x50bd800` runs with `edx` 0 (`rdi` = frame `0x1010`,
  `0x59070c1`) and `edx` 1 (frame `0xdc0`, `0x59070e6`). It has the same selection as
  `0x22efa60` (`0x50bd811..0x50bd838`), and it stores `users[edx]` at record `+0x100`/`+0x110`
  and word 0 = 1 (`0x50bdbb7..0x50bdbd0`). The copies at `0x50bd838`/`0x50bd82d` are the only
  frame writers reaching those stores. The one escape on a path to them is the 8-byte slot
  `0x68` (`0x50bdc60..0x50bdc87`, slot `0x64df9f0`).
- **Fill users.** At the store, fill `+0x100` (frame `0x340`) traces back to record 0 `+0x100`
  through the copy at `0x590710a`. Fill `+0x228` (frame `0x468`) traces to record 1 `+0x100`
  through `0x590711d`.
- **Uses.** `0x590730d` reads the marker. `0x5907396` calls the same settlement slot `0x64e5b00`
  with `rdx` = the fill. `0x59073b4` copies the fill out. Four calls get the fill pointer between
  the store and these uses: `0x5906a79`, `0x5907396`, `0x59077df` and `0x59077ec`.

## Implementation and comparison

No Rust change. `src/node115-fees/src/selection.rs` `credited_lane` already encodes lane
`(marker == side)`. This packet supplies the spot meaning of the marker.

**Controls.** `verify.py` re-runs the whole analysis on 25 patched images. Each patched
instruction must decode to the stated text, and each image must fail a check:

- `0x23f0c31` reads `+0xb3`;
- `0x23f0d00` stores to frame `0x58`;
- `0x23f1497` stages at `0x715`;
- `0x23f184a` loads from `0x715`;
- `0x23f1f0d` stores at fill `+0x285`;
- `je`→`jne` at `0x23f1c1b`;
- `xor al, 0` at `0x23f0dcd`;
- `cmove`→`cmovne` at `0x22efa85`;
- `0x23f0b67` jumps past the frame `0x50` store (two bytes);
- `0x23f1e80` copies the fill body from frame `0xcb8`;
- the second record built with `edx` 0;
- `0x5905f46` and `0x590dca6` read `+0xb3`;
- `je`→`jne` at `0x5906f3d`;
- `0x5907234` stores at fill `+0x285`;
- `cmove`→`cmovne` in the twin builders (`0x50bd825`, `0x50be535`);
- `0x590ee41` builds the second record with `edx` 0;
- the reviewer's guard patches, each of which must fail the named semantic check, not only the
  instruction facts: no-fill discriminant 3 at `0x23f17e6` and at twin `0x5906b12`, `cmp rax, 3`
  at `0x23f1fb8`, `jne`→`je` at `0x23f1fc4` and twin `0x59072ce` (all "copy back only for a
  stored fill"), `cmp r15, 1` at `0x23f1e69` ("built records take the store path"), and a
  `0x280`-byte copy back at `0x23f1fdf` ("copies").

All 25 are detected. The first packet version patched the wrong byte in two controls
(`0x23f149b`, the high displacement byte, and `0x22efa86`, the `0f` escape byte). Both were
still detected, but neither tested the change it named. They now patch `0x23f149a` and
`0x22efa87`. The new decode check would catch such a mismatch. The checks that catch each one are listed in `records.json`.

## Results and limitations

| Measure | Value |
| --- | --- |
| Instructions / blocks | 3,417 / 580 in `0x23f0a80`; 2,874 / 464 in each twin; capstone and `x86_115` boundaries equal in all three |
| Jump tables | 3 jumps per function, 5 + 4 + 4 entries |
| Traced chain | 7 definitions in `0x23f0a80` and 9 in each twin, from the marker store to argument `rdx` byte `+0xb2` |
| Instruction facts | 132 + 101 + 101 (capstone text) |
| Discriminant guard | no-fill value 2 = both compare constants; record word 0 = 1 in all three builders |
| Controls | 25 of 25 detected, each patched instruction decoded; 7 guard controls fail their named check |

For spot fills built by `0x23f0a80`, `0x5905cf0` or `0x590da50`, the marker is the incoming
order's side byte s, and `users[s]` is the incoming user. This is the perp result of `RE-004-node115-fill-side-events-115`
again. With the writer lane `sete(marker == selector)` (`0x3c10c43`, `0x3c10e5c`) and the fee
pass flag `(marker == side)` (`0x3c0e500`), the incoming (taker) user gets lane 1 and the cross
rate. The resting (maker) user gets lane 0 and the add rate. That holds if the fill reaches the
writers unchanged.

Assumptions:

- **A1.** A callee writes this frame only through pointers it receives, in an argument register
  or through memory, and only inside the object they point to. 0x421a520 is the only callee
  given the staged side's object, and it is checked to write nothing. The builders' escaped
  8-byte slots end below the copied user.
- **A2.** Calls preserve `rbp`, `rbx` and `r12`-`r15` (SysV).
- **A3.** The jump-table index bytes are valid discriminants: at most 5 and 4 entries.

Over-approximation (calls returning, table entries) only adds paths, so it keeps the
uniqueness results sound.

Unresolved:

- **Settlement.** Settlement `0x3c0c8b0` receives the fill pointer and reads `+0x284`. Whether
  it, or another callee given frame `0x2b0`, rewrites the byte is not shown here. Other such
  callees are at `0x23f174b`, `0x23f27aa` and `0x23f27b7`. `RE-010-node115-exchange-spot-fill`
  compares fill `+0x284` after settlement with its Rust model, but its verify stops at the Rust
  build on main `5d603be7c6`: `compare.rs` is missing the new `OrderRecord` and
  `InsertOrderRequest` fields `builder` and `tif`.
- **Paths not covered.** The producers into `0x241a3c0` and fills from other constructors are
  not covered. In the twins the staged and resting users are named by analogy with `0x23f0a80`.
  Their sources before `0x5906ede`/`0x5906b7d` are not traced.
- **Byte `+0xb2`.** Its value range is not established. Whether a value other than 0 or 1
  reaches the writer is open.

No progress gate is requested. This is not a binary-equivalence claim.

Next question: do the spot producers `0x22f09c0`, `0x22f14e0`, `0x5b018a0` and `0x5b03040` carry
fill `+0x284` unchanged into `0x241a3c0`, `0x593be40` and `0x593cad0`? Does each fill reach the
slot `0x64e5b60` writer once per side, with selector = side?
