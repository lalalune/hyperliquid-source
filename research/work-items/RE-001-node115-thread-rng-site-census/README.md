# RE-001: census of the #115 code that reaches the thread_rng slot and its Rc box; only 0x5bb952c writes the base budget at +0x150

- Component ID: foundation (issue #3906, RNG begin/refill caller boundary)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `d1eb4132aa`
- Claim status: observation (static scans and dataflow over the pinned bytes).
  The roles named under "Users" are inferences and are marked as such.
- Scope included and excluded: every RIP-relative reference in `.text` to the
  thread_rng helpers and the fork counter; every 4-byte `.text` field equal
  to one of the 16 slot offsets `-0x4a8..-0x499`; and a register and
  stack-cell dataflow over every FDE that can hold the TLS slot address, the
  Rc box pointer or a pointer to a handle cell. Excluded: code outside
  `.text`, writes made by external symbols other than the documented `memcpy`
  contract, and execution. The dataflow is a static over-approximation. Its
  limits are listed below.

## Reproduce

From the repository root, with the hydrated pinned artifact, Python 3.12.3,
Capstone 5.0.7 and numpy 2.3.5:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-site-census/verify.py
```

It takes about one minute (58 s on the swarm box). It re-derives every fact
and fails on any difference from [verification.json](verification.json) or
[rows.tsv](rows.tsv). It also asserts the census statements in `check()` and
the eight control results. `--write` regenerates both files after review.
Output is the same under different `PYTHONHASHSEED` values. The captured
node is never executed.

## Method

1. **Reference scan.** Each 4-byte field of `.text` is read as a RIP-relative
   displacement followed by 0, 1, 2 or 4 immediate bytes. A field that names a
   target is decoded with Capstone in a linear sweep of its FDE. It is kept
   only if an instruction ends right after the field and resolves to the
   target. The targets are the lazy initializer `0x5bb9340`, getter
   `0x5bb9730`, TLS destructor `0x5bb9630`, Rc `drop_slow` `0x5bb99c0`, refill
   `0x5bba800`, reseed `0x5bb9850`, seed initializer `0x5bb99e0`, fork handler
   `0x5bb99b0`, the fork counter `0x64fff30`, and every `R_X86_64_RELATIVE`
   slot that holds one of these. File-backed sections other than `.text` and
   `.rela.dyn` contain no 8-byte copy of any target.
2. **TLS scan.** Every `.text` occurrence of the 4 bytes of each slot offset
   `-0x4a8..-0x499` is decoded and classified. A resolved local-exec TLS
   access, including a linker-relaxed one, carries its offset in such a
   4-byte displacement or immediate field.
3. **Dataflow.** A may-analysis over each FDE's CFG uses direct branches,
   fall-through, and edges from each call to its LSDA landing pad. Values are
   the thread pointer + k (`mov r, fs:[0]`), the box + k, a pointer to a cell
   holding the box (`ref`), and rsp + k. They are tracked in registers and in
   8-byte rsp-relative stack cells. Loads from `fs:-0x4a8` or from a `ref`
   yield the box. The box allocation is the call at `0x5bb9476`
   (`mov edi, 0x170` before it). Calls pass tracked arguments to the callee's
   entry state, and the closure grows until nothing changes. Two return
   values are modelled, both pinned: `0x5bb9340` returns its slot argument and
   `0x5bb9730` returns the box. The first time a function's return summary
   grows, its RIP-relative callers become roots. A strong-count `dec` through
   a handle reloaded from a stack cell releases that cell, so reuse of the
   cell after the drop is not followed. Capstone 5.0.7 marks
   `movups`/`movq`/`vmovdqu`/`vmovups` stores as reads, so a memory operand in
   Intel position 0 also counts as written (control 5).

The roots are the 55 FDEs in which a slot-offset field decodes as an operand.
The closure analysed 74 FDEs in 84 runs. Every sweep covered its whole FDE.

## Evidence

Coordinates are ELF virtual addresses.

**Lazy initializer and TLS slot.** `0x5bb9340` has exactly nine references,
all `call 0x5bb9340` and each preceded by `xor esi, esi`:

| FDE | call | role (inference) |
| --- | --- | --- |
| `0x1501360` | `0x1501690` | draw window (reseed packet) |
| `0x1562120` | `0x15622b2` | inline `next_u64`, then `x % n == 0` |
| `0x2cad810` | `0x2cad965` | ring-buffer shuffle through `0x2933eb0` |
| `0x2cc1120` | `0x2cc4ddb` | the same shuffle inside a 34 KB function |
| `0x4e36fb0` | `0x4e37031` | handle to `0x5a8a610` |
| `0x4e37090` | `0x4e37111` | handle to `0x57e91c0` |
| `0x5646050` | `0x56461a5` | ring-buffer shuffle through `0x5a8a350` |
| `0x5a70e20` | `0x5a70eed` | inline `next_u32` |
| `0x5bb9730` | `0x5bb9768` | standalone getter |

No slot, relocation or other code reference holds `0x5bb9340`. So every
caller passes `init = None` (RSI = 0). The `init`-argument path behind
`test rsi, rsi` at `0x5bb9367` is the seven instructions
`0x5bb936c..0x5bb9382`. The init packet lists them as unexecuted, and they are
unreachable in #115.

The TLS scan found 1,584 fields. 9 are `cmp byte ptr fs:[-0x4a0], 1` and 15
are `lea r, [tp - 0x4a8]` on a register loaded from `fs:[0]`. These 24 lie in
exactly the nine FDEs above and use only offsets `-0x4a8` and `-0x4a0`. Of
the rest, 274 are `rbp`-based frame accesses, 2 are RIP-relative operands
(for example `lea r9, [rip - 0x4a0]` at `0x5bdf6c9`), and 1,284 are byte
matches inside other fields. No slot offset occurs as an immediate operand,
and no instruction writes the slot through `fs:`. Only `0x5bb9340` stores the box
into the slot (`0x5bb9558`, the only escape the dataflow reports).

**Getter.** `0x5bb9730` has no direct reference. Only the RELATIVE slot
`0x64e73f0` holds it, and that slot is called twice: `0x2ae55a4` in FDE
`0x2ae41e0` and `0x2cdf6aa` in FDE `0x2cde430`. Both store the handle at a
stack cell, pass its address to `0x2e22690`, and drop the handle.

**Box users.** The closure gives 26 FDEs that access the box. Their writes
are listed below (byte ranges of the `0x170`-byte box, from
[verification.json](verification.json) `box_users`; every access is a row of
[rows.tsv](rows.tsv)). The nine FDEs in rows 2 and 3 are the draw windows:
each inlines the cursor and remaining-budget update with its refill and
reseed calls.

| FDE(s) | entry | box writes |
| --- | --- | --- |
| `0x5bb9340` | slot address in RDI | `+0x0..+0x168` (the constructor; `+0x150` by `0x5bb952c`) |
| `0x1501360`, `0x1562120`, `0x5a70e20` | TLS | `+0x0` count, `+0x110` cursor, `+0x158` remaining |
| `0x2933eb0`, `0x5a8a350`, `0x5a8a1d0` (RDI), `0x5a8a610`, `0x57e91c0` (RDX), `0x273fe80` (RSI) | handle pointer | `+0x110`, `+0x158` |
| `0x2cad810`, `0x2cc1120`, `0x4e36fb0`, `0x4e37090`, `0x5646050`, `0x5bb9730`, `0x2ae41e0`, `0x2cde430`, `0x5bb9630` | TLS, getter or slot | `+0x0` only |
| `0x5bb9850` reseed | core `+0x120`, results `+0x10` | `+0x120..+0x150` (key, counter, nonce), `+0x158`, `+0x160` |
| `0x5bba800` refill and its arms `0x5bb9a60`, `0x5bba120`, `0x5bbb030`, `0x5bbb630` | core, results | `+0x10..+0x110` results, `+0x140..+0x150` counter |
| `0x5bb99c0` drop_slow | handle or slot | `+0x8` weak count |

`0x2e22690` passes its handle pointer straight to `0x273fe80` and touches no
box byte. CPU detection `0x5cadd50` is reached with stale box-derived argument
registers and touches no box byte. The `memcpy` call at `0x273ff7b` gets a
box-derived source (RSI). Under the C `memcpy` contract it only reads the
results buffer.

**Base budget.** Exactly one instruction in the 26 FDEs writes any of the 8
bytes at `+0x150` (bytes `+0x150` to `+0x157` inclusive):
`0x5bb952c mov qword ptr [rax + 0x150], 0x10000`. The 16-byte
stores nearest to it end at `+0x150` (reseed `0x5bb998b movaps [r14 + 0x20]`,
refill counter stores), and the 8-byte stores after it start at `+0x158`. The
test is an overlap (`base_writes()`): a write counts if it starts below
`+0x150` and reaches into it, or starts inside it. Controls 1, 2, 6 and 7
exercise that rule. No box write has an unknown offset. No indirect jump is
reached with a live tracked value.

**Fork counter.** `0x64fff30` has 20 references: 19 loads
(`mov rdx, qword ptr [rip + ...]`) in the nine draw windows, and `lock inc`
at `0x5bb99b0`. No relocation or file-backed pointer names it. This closes
the fork-handler packet's open point: the handler is the only writer in
`.text`.

**Other references.** The reseed slot `0x64e0988` (19 calls) occurs only in
the nine draw windows. The refill slot `0x64e0980` (20 calls) occurs in the
same nine windows and once in `0x5bb9850`. The drop slot `0x64e09a0` occurs 22
times: twice in each of the 10 FDEs that hold handles, and once each in
`0x5bb9340` and `0x5bb9630`.

**Left-over return values.** Three functions can return with the box still
in RAX. `0x2cad810` has one caller (`0x2ad7793`) and `0x5646050` has one
(`0x5a85309`). In both, the next instruction overwrites RAX without reading
it (`mov rax, qword ptr [rbx + 0x18]`, `mov rax, qword ptr [r12 + 0x18]`).
`0x5bb9630` is referenced only by the destructor registration
`0x5bb9578 lea rsi, [rip + 0xb1]`. None of the three is named by a RELATIVE
slot.

**Users (inference).** `0x273fe80` draws 32 bytes through `fill_bytes`. It
byte-swaps the four limbs (`bswap` at `0x273ffac..0x273ffb5`) and loops
until the big-endian value is nonzero and below the secp256k1 group order.
The constants `0x402da1732fc9bebf` and `0x4551231950b75fc5` are the two's
complements of the order's low limbs. Both getter callers reach it through
`0x2e22690`, so the getter's only users draw such a scalar (for example a
secp256k1 secret key or nonce). `0x2933eb0` / `0x5a8a350` are a `u64`
`sample_single_inclusive` (`bsr` zone, `mul`). The panic string at
`0x5ffe2d` has length `0x19`, which matches "cannot sample empty range".

## Controls

Each control is re-derived by `verify.py` on a patched copy of the bytes.
Controls 1, 2, 6, 7 and 8 list the base writers that `base_writes()` finds
in the patched FDE. `census()` builds `base_writers` with the same function.
Control 6 runs `0x5bb9850` from its census entry state (RDI = box + 0x120,
RSI = box + 0x10). Control 8 runs `0x5bbb030` from its census entry state
(RDI = box + 0x120, RDX = box + 0x10).

| Patch | Measured | Result |
| --- | --- | ---: |
| `0x15013db` `58->50` (window store `+0x158 -> +0x150`) | base writers in `0x1501360` | `0x15013d8` |
| `0x5bb952f` `50->48` (constructor store `-> +0x148`, ends at `+0x150`) | base writers in `0x5bb9340` | none |
| `0x4e36fed` `4889e2->4889da` (`mov rdx, rsp -> rbx`) | handle passes to `0x5a8a610` | 0 |
| `0x15622b3` `89->88` (call target `-> 0x5bb933f`) | lazy-init references | 8 |
| none, `0x5bb950b movups [rax + 0x118], xmm0` | Capstone write flag / packet rule | 0/1 |
| `0x5bb998f` `20->21` (reseed 16-byte store `+0x140 -> +0x141`) | base writers in `0x5bb9850` | `0x5bb998b` |
| `0x15013db` `58->57` (window store `+0x158 -> +0x157`) | base writers in `0x1501360` | `0x15013d8` |
| `0x5bbb576` `20->21` (RW-classified 16-byte store `0x5bbb572` `+0x140 -> +0x141`) | base writers in `0x5bbb030` | `0x5bbb572` |

Control 6 starts below `+0x150` and covers only the base's first byte (bytes
`+0x141` to `+0x150`). Control 7 starts at its last byte (bytes `+0x157` to
`+0x15e`). Control 8 covers the same bytes as control 6, with a write that
the packet classifies `RW`. The patched writes of controls 1, 2, 6 and 7 are
all `W`. Capstone 5.0.7 marks the memory operand of
`0x5bbb572 vmovdqa xmmword ptr [rdi + 0x20], xmm1` (`c5 f9 7f 4f 20`) as
read, and `access()` adds the write for an operand-0 destination. `verify.py`
asserts that the patched record is `box +0x141`, 16 bytes, `RW`. In
[rows.tsv](rows.tsv), 39 of the 306 box rows are `RW`: 32 `inc`/`dec` of the
Rc counts at `+0x0` and `+0x8`, and 7 stores (4 `movups`, 2 `vmovdqa`,
1 `vmovups`). Two of the six
16-byte stores that end at `+0x150` are `RW`: `0x5bbb572` and `0x5bbb8a9`.
The unpatched stores next to the base, 16 bytes ending at `+0x150` and 8
bytes starting at `+0x158`, must not count: `check()` fails if
`base_writers` lists any of them. The patched copies are only analysed,
never executed.

**Correction** (review of `1b7c4cd918`). Controls 1 and 2 used to filter the
records with their own expressions, control 1 with `offset == +0x150`, and no
recorded write straddles `+0x150`. Replacing the census rule with
`off == BASE` left every output unchanged, so that mutant passed a plain run
(reproduced on the pre-fix script). The results of controls 1 and 2 are
unchanged; writer lists replace the counts 1 and 0. Controls 6 and 7 first
moved the stores to `+0x148` and `+0x154` (`4273eeb67a`). The edge offsets
above also reject the two off-by-one rules at the end of this table.

**Correction** (review of `d619277610`). Controls 1, 2, 6 and 7 patch only
pure writes, so a rule that counted only `acc == 'W'` and dropped the `RW`
rows passed a plain run with the same outputs (reproduced on `d619277610`).
Control 8 rejects it. The census itself was right: no `RW` row in
[rows.tsv](rows.tsv) overlaps `+0x150..+0x157`, so `rows.tsv` and every
census fact are unchanged; `verification.json` gains only the control 8
record.

Each rule below replaced the test in `base_writes()` in a plain run
against the committed outputs:

| Rule | Result |
| --- | --- |
| `acc == 'W'` instead of `'W' in acc` | fails: control 8 gives none |
| `off == BASE` | fails: controls 6, 7 and 8 give none |
| `off <= BASE and off + size > BASE` | fails: control 7 gives none |
| `off < BASE + 8 and off + size >= BASE` | fails in `check()`: `0x5bb9525` (`+0x148`, 8 bytes) and the six 16-byte `+0x140` stores are listed |
| `off <= BASE + 8 and off + size > BASE` | fails in `check()`: the `+0x158` stores are listed |
| `off < BASE + 7 and off + size > BASE` | fails: control 7 gives none |
| `off < BASE + 8 and off + size > BASE + 1` | fails: controls 6 and 8 give none |

## Implementation and comparison

No Rust changes. This settles the open point of
[RE-001-node115-thread-rng-init-emulation](../RE-001-node115-thread-rng-init-emulation/README.md)
("Other writers of the box were not searched") within the limits below.
Every #115 box is built by `0x5bb9340` with base `0x10000`, and no other
instruction in the census writes `+0x150`. So the base of a #115 ThreadRng is
always `State::THREAD_RNG_BUDGET` in `node115-rng-buffer-selection`. The 13
`base - 256` overflow rows of
[RE-001-node115-rng-reseed-emulation](../RE-001-node115-rng-reseed-emulation/README.md)
need a base below `i64::MIN + 256`, so they cannot occur for boxes the node
builds. They remain valid rows of the policy model's wider `State` domain.

## Results and limitations

The census statements hold on the pinned bytes:
- 9/9 lazy-init calls pass RSI = 0;
- 24 slot instructions, all in those 9 FDEs;
- 2 getter calls;
- 26 box-user FDEs;
- 1 writer of `+0x150` and 1 writer of the fork counter;
- 8/8 controls give their declared results.

[rows.tsv](rows.tsv) has 343 access rows: 306 box, 8 handle-cell and 29
slot. No byte window, gate or generated file changes.

Limits:
- Linear sweeps assume code-only FDEs (every sweep ended exactly at its FDE
  end).
- Jump-table targets are not followed. No indirect jump was reached with a
  live value.
- Values in vector registers or in heap memory are not tracked. The only
  store of a tracked value outside the stack is the slot install at
  `0x5bb9558`.
- Return values are modelled only for `0x5bb9340` and `0x5bb9730`. The three
  left-over returns above are checked only at the instruction after each
  call.
- External symbols are not analysed. The only one called with a tracked
  argument is `memcpy`.
- References from outside `.text` (`.init`, `.fini`, `.plt`) and computed
  jumps into the helpers are not scanned.

Next question: does the release build of `rand 0.8.5`'s `ThreadRng`
`next_u32` / `next_u64` / `fill_bytes`, compiled for #115's toolchain, produce
the windows found here (`0x5a70e20`, `0x1562120`, `0x273fe80`)? An emulation
of those three windows against `node115-rng-buffer-selection` would extend the
replay beyond `0x1501360`.
