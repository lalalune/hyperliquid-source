# RE-011: Census and sort of every node #115 caller of the state reads 0x3d48970/0x3d48700

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `eff09793726c497e82b5470d34ae95ce9179699b`. No upstream source was used.
- Claim status: **observation** for the census, the result-buffer bindings,
  the tag tests and their exits, the instruction facts and the constant
  (all re-derived by `verify.py` from the ELF with Capstone). **Inference**:
  the labels absent, found and error for tags 0, 1 and 2 and the domain of
  the reads (tags 0, 1, 2; error sub-tags 3, 4) come from
  `RE-011-node115-state-read-tags`, which executed the reads.
- Scope included: every reference to the account read `0x3d48970` and the
  storage read `0x3d48700` in .text, .rela.dyn and .rela.plt. For each call,
  how the caller tests the returned tag and error sub-tag up to the first
  branch on anything else. Excluded: what the callers do after that point,
  what their containing functions are, and the code at the exits.

## Question and prior work

`RE-011-node115-state-read-tags` executed both reads, showed that they return
only tags 0, 1 and 2 (error sub-tags 3 and 4), and checked three consumers
(`0x43c89a0`, `0x43c8f80` and loader `0x433bcf0`; six calls). Its next
question was: which other functions call the reads, and do their tests agree
on that domain? An earlier raw E8/E9 scan in this lane listed candidate call
sites but did not validate them.

## Reproduce

From the repository root (Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5; the
node is never executed):

    python3 research/work-items/RE-011-node115-state-read-callers/verify.py   # ~3 s
    sha256sum -c research/work-items/RE-011-node115-state-read-callers/MANIFEST.sha256

`verify.py --write` regenerates `records.json` (SHA-256
`5e8381021cc452d00db939c0309a98af372a51ed707630e7541d0bd7c3266f31`)
deterministically. Without `--write`, the derivation must equal the
committed file.

## Census

- Every 4-byte window of .text (`0x1419300..0x63f0a00`, 83,719,936 bytes) was
  read as a rel32 ending 4 bytes later. 29 windows resolve to a read.
- Each window was located in the linear Capstone decode of its FDE (every
  decode covers its FDE exactly).
- 28 windows are the operands of direct `call` instructions: 22 to the
  account read and 6 to the storage read.
- The 29th window, `0x3d486b2`, is the opcode and immediate of
  `mov edx, 2` in `0x3d48680..0x3d486f9`, not a reference.
- No `jmp`, conditional jump or RIP-relative operand refers to a read.
- No .rela.dyn or .rela.plt entry has a read as its addend, so no pointer to
  either read is stored in data.
- No branch in the functions within 0x200 bytes of either read enters it.

The 28 calls lie in 20 functions. Six calls, in three functions, are
already covered by the state-read-tags packet. The 22 new calls (18 account,
4 storage) are in 17 functions:

| Call | Read | FDE | rdi | Error test | Absent/found split |
|---|---|---|---|---|---|
| `0x29a7120` | account | `0x29a6b90..0x29a9e57` | `mov rdi, r15` (*) | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x2a3e567` | account | `0x2a3e430..0x2a3eb51` | `lea rdi, [rsp + 0x50]` | `cmp rax, 2; jne` | `cmp eax, 1; jne` |
| `0x2a3e699` | account | same | `lea rdi, [rsp + 0x50]` | `cmp rax, 2; jne` | `cmp eax, 1; jne` |
| `0x2a47887` | account | `0x2a47710..0x2a47da3` | `lea rdi, [rsp + 0x50]` | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x2a47991` | account | same | `lea rdi, [rsp + 0x50]` | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x2a4c609` | account | `0x2a4c480..0x2a4d0da` | `lea rdi, [rsp + 0x10]` | `cmp dword ptr [rsp + 0x10], 2; jne` | branchless bit-0 select |
| `0x2a4c725` | account | same | `lea rdi, [rsp + 0x10]` | `cmp dword ptr [rsp + 0x10], 2; jne` | branchless bit-0 select |
| `0x3c27a69` | storage | `0x3c27a20..0x3c27b98` | `mov rdi, rsp` | `cmp eax, 2; jne` | `test rax, rax; je`, first |
| `0x3c27bd6` | account | `0x3c27ba0..0x3c27d08` | `lea rdi, [rsp + 0x20]` | `cmp eax, 2; jne` | `test rax, rax; je`, first |
| `0x3c28829` | storage | `0x3c287d0..0x3c28a81` | `lea rdi, [rsp + 8]` | `cmp eax, 2; jne` | `test rax, rax; je`, first |
| `0x3c28dc1` | account | `0x3c28d80..0x3c29085` | `mov rdi, rsp` | `cmp eax, 2; jne` | `test rax, rax; je`, first |
| `0x4211d77` | account | `0x42119d0..0x4212262` | `mov rdi, rbp` (*) | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x432395e` | account | `0x4323870..0x4323f10` | `lea rdi, [rsp + 0x40]` | `cmp rax, 2; jne` | `cmp eax, 1; jne` |
| `0x43440c9` | account | `0x4344040..0x4344cee` | `lea rdi, [rsp + 0x50]` | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x434d027` | account | `0x434cff0..0x434d155` | `lea rdi, [rsp + 0x70]` | `cmp rax, 2; jne` | `test rax, rax; je` |
| `0x434d0ba` | storage | same | `lea rdi, [rsp + 0x20]` | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x434d192` | account | `0x434d160..0x434d2b2` | `lea rdi, [rsp + 0x70]` | `cmp rax, 2; jne` | `test rax, rax; je` |
| `0x434d219` | storage | same | `lea rdi, [rsp + 0x20]` | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x434d30a` | account | `0x434d2c0..0x434d930` | `lea rdi, [rsp + 0x90]` | `cmp rax, 2; jne` | `cmp eax, 1; jne` |
| `0x434d958` | account | `0x434d930..0x434da9b` | `lea rdi, [rsp + 0x40]` | `cmp rax, 2; jne` | `cmp eax, 1; jne` |
| `0x56024da` | account | `0x5601e50..0x5605ed6` | `mov rdi, r15` (*) | `cmp rax, 2; jne` | `test al, 1; je` |
| `0x560656a` | account | `0x5605ee0..0x5609de8` | `mov rdi, r14` (*) | `cmp rax, 2; jne` | `test al, 1; je` |

For the four `(*)` calls the buffer register's definitions reaching the call
over direct edges are all `lea reg, [rsp + X]` with one X, and the code after
the call reads `[rsp + X]`: `0x450` (5 definitions), `0x290`, `0x370` and
`0x360` (1 each). Jump-table and unwind edges are not resolved, so 6, 7, 17
and 18 edge-less instructions end those searches. Every other rdi has a
single definition over direct edges, a few instructions before the call.

`records.json` holds, per call, the path and exit of every input below.
`verify.py` also checks the other columns.

## Sorting by tag test

A small evaluator starts at each return address. It knows only the result
words given (the tag; for an error also the sub-tag at `+8` and the message
capacity at `+0x10`). It follows `mov` loads, `cmp`/`test` and conditional
jumps on those words, and stops at the first branch on any other value, call,
return, indirect jump or write to `rsp`.

The absent/found split is the first test at which the paths of tag 0 and
tag 1 part. All 28 calls sort into five groups:

| Split | New calls | With the six known calls |
|---|---:|---:|
| `test al, 1; je` after the error test | 9 | 11 |
| `cmp eax, 1; jne` after the error test | 5 | 6 |
| `test rax, rax; je` after the error test | 2 | 5 |
| `test rax, rax; je` before `cmp eax, 2; jne` | 4 | 4 |
| none: branchless bit-0 select | 2 | 2 |

The two select calls, `0x2a4c609` and `0x2a4c725`, are checked as
instruction facts:

- The result is copied to `[rsp + 0x90]` (`0x2a4c790`, `0x2a4c7f7`).
- `test cl, 1; cmovne rax, rdx` (`0x2a4c7d8`, `0x2a4c83f`) picks either
  `copy + 0x28` or the 32 bytes at `0x4585a0`.
- That 32-byte value is copied to `[rsp + 0x70]` and passed by pointer
  (`rdx`) to `0x3d48830` (`0x2a4c889`). The second select reaches
  `0x3d48830` at `0x2a4cc13` (from the records).
- `0x4585a0` holds
  `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`. That is
  the published Keccak-256 of the empty string (a comparison, not a
  computation here).
- So an absent account gets the empty code hash. `0x434d30a` reaches
  `0x3d48830` on both its absent and found paths.

## Agreement on the reads' domain

`verify.py` requires the following for all 28 calls:

- **Errors.** Tag 2 with sub-tag 3 or 4 frees the message through GOT
  `0x64df4a0` (RELATIVE `0x635de30`) when its capacity is nonzero, and
  never when it is 0. `0x4211d77` separates sub-tags 3 and 4 (`cmp rax, 3;
  jne` at `0x4211db2`), but both paths free the message the same way.
- **Unreachable arms.** The sub-tag 2 arm (`je`, which reaches
  `call qword ptr [rax]` at every call, the boxed drop) and the sub-tag 0/1
  arm (`jb`) are taken by no result the reads return.
- **Separation.** Absent, found and each error part from one another at a
  common tag test with opposite outcomes. The two branchless selects are the
  exception for absent and found; they part by bit 0 of the copied tag.

So every caller treats tag 0 as absent, 1 as found and 2 (sub-tags 3, 4) as
an error with an owned message.

The probes show that this agreement depends on the domain. On words the reads
never return, the groups disagree:

| Raw tag | `test al, 1` | `cmp eax, 1` | `test rax, rax` (after) | `test rax, rax` first, `cmp eax, 2` | select |
|---|---|---|---|---|---|
| 3 | found | absent | found | found | not an error |
| 2^32 | absent | absent | found | found | not an error |
| 2^32 + 1 | found | found | found | found | not an error |
| 2^32 + 2 | absent | absent | found | **error** | **error** |

The dword error tests (`cmp eax, 2` and `cmp dword ptr [...], 2`) treat
2^32 + 2 as an error; the qword ones do not.

## Results

- Census: 28/28 rel32 calls validated (22 new). There is 1 non-reference
  window, 0 relocations and 0 neighbouring branches.
- 20 functions; result buffer bound for 28/28 calls (24 directly, 4 over
  direct edges only).
- Sort: 28/28 calls fall into the five groups above, re-derived from the
  paths.
- Agreement on tags 0, 1, 2 with sub-tags 3, 4: 28/28.
- Instruction facts and constant: 20/20.
- Controls: 104/104 caught. Per call: call opcode to `jmp`, rel32 low byte
  + 1, and the first conditional jump after the call inverted, each on that
  call's FDE (84). Plus one byte of each fact (19) and of the constant (1).

## Limits and next question

- The evaluator stops at the first branch on any other value. What the
  callers do with an absent or found result after that point is not
  analysed. Neither are the exits (`0x3c29090`, `0x3c29370`, `0x5c3c370`,
  `0x3d48830`, ...) or the boxed-drop arms.
- The buffer bindings use direct edges only; jump-table and unwind edges
  are not resolved (this matters most for the four register calls).
- Which components the 17 new functions belong to is not established here.
  Some are named in other packets, for example `0x29a6b90` in
  `RE-010-node115-end-block-caller` and `0x434d2c0` in
  `RE-011-node115-evm-dual-block-and-core-writer`.
- No Rust code changed. No byte-window, registration or progress-gate claim.
- Next question: is `0x3d48830` (called with the account's code hash, or the
  empty code hash for an absent account) a third state read with the same
  result domain, and who calls it?
