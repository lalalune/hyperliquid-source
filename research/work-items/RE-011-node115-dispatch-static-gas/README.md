# RE-011: Locate the node #115 EVM static-gas charge and its per-spec price tables

- Component ID: `evm` (HyperEVM execution, issue #3918, task RE-011).
- Target release and full SHA-256: node #115, `artifacts/node/115/hl-node`,
  105,896,032 bytes, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Coordinates are ELF virtual addresses; window ends are exclusive.
- Source commit / reference commit: origin/main
  `38ea2d5bebba9dffb179aef42ad7de3485052142`. No upstream source was used.
  Names such as SLOAD, LOG or "static price" are labels from the standard EVM
  opcode numbering; nothing below depends on them.
- Claim status: **observation** for every address, instruction, relocation,
  import, rodata digest and reference count below (re-derived by `verify.py`).
  **Reconstruction compared with executed #115 code** (interpreted by
  `tools/x86_115.py` with stubbed callees, see "Executed-code validation")
  for the price tables both drivers build for each of the 256 spec-byte values,
  for both dispatch loops and for the halt routine on the paths the loops use.
  **Inference** for the fork meaning of the spec byte, for the claim that
  driver B's frames receive the same byte in `+0x1a9` (traced for driver A
  only), and for the clock path of loop A (disassembly only, not executed).
- Scope included: the instruction-table part of driver A `0x2962aa0` (table
  `0x6441210`) and driver B `0x29a1290` (table `0x6441f00`), which copies the
  256 handler pointers into a 0xa00-byte block and writes one u16 static price
  per opcode at block `+0x800`; dispatch loop A `0x22d9070` and loop B
  `0x29a3390` (inline in driver B), which subtract that price from the gas word
  `+0x188` before calling the handler; the halt routine `0x432cd90`, which sets
  the gas word to zero on status 0x20; loop A's step counter and timeout flag.
  Excluded: the handlers (stubbed; their own charges are in other packets),
  handlers that set an action or clear the running flag `+0x149`, what the halt
  routine copies into the action record, loop A's clock read and deadline
  comparison `0x22d9147..0x22d9240` and the log hook `0x5adf700` it calls after
  LOG0..LOG4, the code after each loop returns, the other opcode-table families
  (`0x6485ef8`, `0x6486c60`, `0x649eea0`; other packets), and where the drivers'
  callers take the spec byte from.

## Prior work and what is new

Six RE-011 packets map handler bodies reached through tables `0x6441210` and
`0x6441f00` and exclude the static charge:
`RE-011-stack-control-flow-115` ("the dispatcher loop, static gas"),
`RE-011-context-memory-log-115` ("static gas (not charged inside these
bodies)"), `RE-011-transient-storage-115` ("the dispatcher that charges the
static gas"; it states a price of 100 without checking it),
`RE-011-blockhash-create-frame-115`, `RE-011-arith-exp-bitwise-115` (also asks
who writes `+0x1a9`) and `RE-011-node115-sstore-journaled-db` ("the static
(warm) SLOAD and SSTORE gas charged outside the handlers").
`RE-021-callframe-input-115` described loop B's in-place subtraction at
`0x29a33b0` and read a price of 3 for opcode 0x37 from one construction path,
"conditional on the later table retaining that value". `RE-021-call-host-115`
described driver A's copy lineage (`0x2962fd5`, `0x2963284`, `0x296476b`) and
loop A's subtraction at `0x22d90f3` from the disassembly, without executing
either. `evm-log-opcodes-115` also excludes "the interpreter loop that charges
static gas", but its handlers sit in the other table families `0x6485ef8`,
`0x6486c60` and `0x649eea0`, whose loops and prices this packet does not map;
that exclusion stays open.

New here: both table builders executed for every spec byte, both loops
executed over the built tables, the halt routine executed, a whole-`.text`
reference scan showing these two drivers are the only code that names the
tables and price runs, and a Rust model (`static_gas`, `step`, `dispatch`,
`dispatch_timed`, `sload_step`, `sstore_step` in
`src/node115-sstore-journaled/lib.rs`) checked against all of it.

## Reproduce

From the repository root (Linux x86-64, Python 3.12.3, Capstone 5.0.7,
NumPy 2.3.5, cargo 1.95.0; the node is never executed):

    python3 research/work-items/RE-011-node115-dispatch-static-gas/verify.py            # ~25 s
    python3 research/work-items/RE-011-node115-dispatch-static-gas/emulate.py --check   # ~15 s
    python3 research/work-items/RE-011-node115-dispatch-static-gas/mutation_controls.py --check
    (cd src/node115-sstore-journaled && cargo +1.95.0 test --offline --locked && cargo +1.95.0 test --offline --locked --release)
    sha256sum -c research/work-items/RE-011-node115-dispatch-static-gas/MANIFEST.sha256

`emulate.py` without `--check` rewrites `tests/dispatch-tables.txt` (263
lines, SHA-256 `c6b00a80be459c7eb51027af584421f8408bf79e6524996164cb5b8cc983c584`)
and `tests/dispatch-loops.txt` (3,003 lines,
`c956a27314d729730ce81f36bc840402e709a13a128d197c899e19ea8424a60d`)
deterministically (fixed seeds). `mutation_controls.py` builds copies of the
crate under `work/` only.

## Evidence

FDE extents: driver A `0x2962aa0..0x296754d`, driver B `0x29a1290..0x29a5fca`,
loop A `0x22d9070..0x22d949c`, halt `0x432cd90..0x432cf66`, no-op
`0x5adf8b0..0x5adf8b1`, frame initializer `0x29837a0..0x298632d`.

Table builders (both drivers have the same shape):

| Step | Driver A | Driver B |
| --- | --- | --- |
| spec byte register | `r12b`, loaded at `0x2962b45` from `[rsp+0xf88]` | `bpl`, loaded at `0x29a12e1` from `[rsp+0xd78]` |
| byte stored in the context at `+0x268` | `0x2962efe` (context `rsp+0xb40`) | `0x29a1457` (context `rsp+0x230`) |
| cutoffs | `cmp r12b, 2` `0x2962f18`; `cmp r12b, 6` `0x2962f26` (`jb`, `jne`) | `0x29a14a1`, `0x29a14ac` |
| SLOAD price 50 / 200 / 800 / 100 | `0x2962f58` / `0x2962f80` / `0x2962f33` / `0x2962fb2` | `0x29a14e4` / `0x29a1503` / `0x29a14bb` / `0x29a1517` |
| table address | `lea rsi, [rip+...]` `0x2962fd5` -> `0x6441210` | `0x29a1535` -> `0x6441f00` |
| block allocation | `call [0x64df480]` `0x296305a` | `0x29a15ba` |
| SLOAD price store | `mov [r13+0x8a8], ax` `0x296310e` | `mov [r15+0x8a8], ax` `0x29a1678` |
| prices 0x55..=0xf0 | 0x138 bytes from `0x601af2` to block `+0x8aa` (`0x2963119..0x2963127`) | `0x29a168a` |
| block kept for the loop | `0x2963284` `[rsp+0x1460]` | `0x29a17f5` `[rsp+0xef0]` |

Rodata price runs (u16 little endian, SHA-256 in `verify.py`): `0x601a48`
(0x60 bytes, opcodes from 0x00), `0x601aac` (0x10 bytes), `0x601ac8` (0x20
bytes, opcodes 0x40..=0x4f), `0x601af2` (0x138 bytes, opcodes 0x55..=0xf0);
other prices are builder immediates (for example `movabs` at `0x29630d8` holds
0x50..=0x53 = 2, 3, 3, 3).

Reference scan: every 4-byte displacement in `.text` (83,719,936 bytes) is
tested as a RIP-relative operand, and each hit is confirmed by decoding the
instruction that ends after it. Exactly one instruction names each opcode table
(`0x2962fd5`, `0x29a1535`) and exactly 20 point into the price runs
(`0x601a48..0x601c2a`), 10 in each driver; no `R_X86_64_RELATIVE` relocation
targets these ranges. Table slots `0x54`/`0x55` relocate to SLOAD `0x2993ff0`
and SSTORE `0x2994990` (A) and `0x2993bd0` and `0x2994490` (B).

Loop A `0x22d9070` (called at `0x296476b` with `r8` = block, `r9` = block
`+0x800`): counter `[rbx+0x18]` read `0x22d90a5`; when its low 10 bits are zero
(`0x22d90a9`) the clock path `0x22d9130` runs unless the flag `[rbx+0x20]` is
set (then `or rax, 1` `0x22d925a` and halt); otherwise the flag is read
`0x22d90b4`, the counter incremented `0x22d90b8` and stored `0x22d90bb`, and a
set flag halts with 0x20 (`0x22d9265`). Then running flag `0x22d90c7`, pc
`0x22d90d5`, opcode `0x22d90dc`, handler `[r13+rbx*8]` `0x22d90e9`, price
`[r12+rbx*2]` `0x22d90ee`, **`sub [r15+0x188], rcx` `0x22d90f3`, `jb
0x22d9280` `0x22d90fa`** (status 0x20), `call rax` `0x22d9106`. A nonzero status
with no pending action (`[r15+0x110]` = 0x38, `0x22d9282`) calls the halt
routine through GOT `0x64e4e40` (`0x22d9296`).

Loop B `0x29a3390` (block from `[rsp+0xef0]` at `0x29a336c`): pc
`0x29a3390`, opcode `0x29a3397`, handler `[rbx+rcx*8]` `0x29a33a4`, price
`[rbx+rcx*2+0x800]` `0x29a33a8`, **`sub [rbp+0x188], rcx` `0x29a33b0`, `jb
0x29a33c7` `0x29a33b7`** (status 0x20), `call rax` `0x29a33bf`, `je 0x29a3390`
on status 0 `0x29a33c3`; with no pending action (`0x29a33d0`) the halt routine is
called at `0x29a3750`.

Halt `0x432cd90`: `cmp bl, 0x20` `0x432cda0`, `mov qword [r14+0x188], 0`
`0x432cda5`, running flag cleared `0x432cded`, status stored at `+0x110`
`0x432ce89`. The `sub` stores the wrapped gas word before the borrow test; on
both paths that end with 0x20 the halt routine then sets the word to 0.

Spec byte to `+0x1a9` (driver A): context copy `rsp+0xb40` -> `rsp+0xff0`, 0x3e0
bytes (`0x2963233..0x2963243`); `0x2964585` passes `rsp+0xff0` to the frame
initializer `0x29837a0` (`0x2964595`), whose two paths read `[reg+0x268]`
(`0x29840b7`, `0x29849e1`) and write interpreter `+0x1a9` (`0x2984ea6`,
`0x2985b04`). Inference: the register read at those two sites holds the
passed context (the flow inside `0x29837a0` is not traced); driver B's frame
setup is not traced.

## Implementation and comparison

`src/node115-sstore-journaled/lib.rs` (MIT, edition 2024, no dependencies,
`Cargo.lock` committed): `static_gas(spec, opcode)` (four price sets: spec 0..=1,
2..=5, 6, from 7), `halt`, `step` (charge with `checked_sub`, borrow -> 0x20
and gas 0 without calling the handler, nonzero handler status -> halt),
`dispatch` (loop B), `Timer` and `dispatch_timed` (loop A, with the clock as a
closure), `sload_step` and `sstore_step` (static price, then the existing
`sload` / `execute`). `tests/dispatch.rs`:

- `static_prices_match_executed_table_builders`: 256 spec values x 2 drivers
  x 256 opcodes against the executed tables;
- `dispatch_loops_match_executed_0x22d9070_and_0x29a3390`: 3,000 executed loop
  runs (opcode sequence, handler calls with the gas each saw, final status, gas
  word, bytes fetched, counter); static borrow, handler out of gas and other
  handler status must occur in both loops, timeout in loop A;
- `sload_and_sstore_steps_charge_the_static_price_first`: warm SLOAD costs
  exactly the static price per spec set; one gas less halts with 0x20, gas 0
  and the host untouched; SSTORE (static 0) leaves exactly the handler charge.

`mutation_controls.py`: 13 rule mutations of `lib.rs` (SLOAD price, both spec
cutoffs, SSTORE price, CALL-family and SELFDESTRUCT prices, LOG4 price,
inclusive or saturating charge, halt gas rule both ways, timer order and
status) must each fail the crate, and the 11 code-byte controls of `emulate.py`
must each produce vectors the unchanged crate rejects; results in
`mutations.json`. `MANIFEST.sha256` pins this packet's files and the crate
files it adds or changes (`lib.rs`, the crate README, `tests/dispatch.rs` and
both vector files).

## Executed-code validation

`emulate.py` interprets #115 code from the authenticated ELF with
`tools/x86_115.py`:

- Real code: driver A slice `0x2962f18..0x2963184` and driver B slice
  `0x29a14a1..0x29a16eb` (all 256 spec values each); loop A, the whole
  function `0x22d9070`; loop B slice `0x29a3390..0x29a3756`; halt
  `0x432cd90`; no-op `0x5adf8b0`.
- Stubs, arguments checked: `memcpy` (GOT `0x64df508`; image sources are read
  with their relocations applied; the three copies must be the table to the
  stack (0x800), the stack to the block (0x862) and `0x601af2` to block
  `+0x8aa` (0x138)), the allocator `0x6355830` (size 0xa00, block pre-filled
  with 0xa5 so an unwritten price is detected) and every handler, keyed by its
  relocated table entry (the fetched opcode's entry must be the called target;
  arguments interpreter and host; scripted status in `al`, upper `rax` bits
  poisoned). The clock (GOT `0x64e1248`), the log hook, frees and panic entries
  must not run; LOG0..LOG4 are left out of loop A's code.
- Checks inside the generator: the built block's pointer half equals the
  relocated table, no price is left unwritten, and the loops write only the
  action area `+0xb8..+0x120`, the running flag, the gas word and (loop A) the
  counter and flag.
- Instruction coverage: driver slices 99/99 and 92/92, loop B slice 18/18,
  loop A 115/234 (the clock path, LOG hook and action exits are not reached),
  halt 46/95; 717,012 interpreted instructions.

Executed results: the 512 builds yield four distinct tables, the same set for
both drivers at every spec value: spec 0..=1, 2..=5, 6 and 7..=255. Prices from
spec 7 (one u16 per opcode):

| Price | Opcodes |
| --- | --- |
| 0 | 0x00, 0x0c-0x0f, 0x1f, 0x21-0x2f, 0x4c-0x4f, **0x55**, 0xa5-0xe5, 0xe9-0xf0, 0xf3, 0xf5-0xf9, 0xfb-0xfe |
| 1 | 0x5b |
| 2 | 0x30, 0x32-0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41-0x46, 0x48, 0x4a-0x4b, 0x50, 0x58-0x5a, 0x5f |
| 3 | 0x01, 0x03, 0x10-0x1d, 0x35, 0x37, 0x39, 0x3e, 0x49, 0x51-0x53, 0x5e, 0x60-0x9f, 0xe6-0xe8 |
| 5 | 0x02, 0x04-0x07, 0x0b, 0x1e, 0x47 |
| 8 | 0x08-0x09, 0x56 |
| 10 | 0x0a, 0x57 |
| 20 | 0x40 |
| 30 | 0x20 |
| 100 | 0x31, 0x3b-0x3c, 0x3f, **0x54**, 0x5c-0x5d, 0xf1-0xf2, 0xf4, 0xfa |
| 375 | 0xa0-0xa4 |
| 5000 | 0xff |

Only ten opcodes differ between the sets (spec 0..=1 / 2..=5 / 6 / from 7):
0x31 20/400/700/100, 0x3b and 0x3c 20/700/700/100, 0x3f 400/400/700/100,
**0x54 50/200/800/100**, 0xf1, 0xf2, 0xf4, 0xfa 40/700/700/100, 0xff
0/5000/5000/5000. **SSTORE 0x55 is 0 in every set**, so its handler's charge
is its whole price; SLOAD's handler charges only what exceeds the static price.

Loop runs (3,000): loop A 1,500 (471 static borrow, 71 timeout, 958 ending with
a handler status: 0x01 94, 0x02 92, 0x03 110, 0x20 120, 0x21 105, 0x2c 111,
0x36 98, 0x50 116, 0xff 112); loop B 1,500 (490 static borrow, 1,010 handler
status: 0x01 91, 0x02 123, 0x03 109, 0x20 116, 0x21 110, 0x2c 126, 0x36 127,
0x50 108, 0xff 100). Spec bytes include 0, 1, 2, 5, 6, 7, 8, 11, 0x0e, 0x80,
0xff and random values. All 961 static borrows end with status 0x20, gas 0
and no call to the fetched opcode's handler.

## Exclusions closed

| Packet | Opcodes | Static price (all sets unless shown) |
| --- | --- | --- |
| `RE-011-stack-control-flow-115` | STOP, JUMP, JUMPI, PC, MSIZE, JUMPDEST, PUSH0, PUSH1..32, DUP, SWAP, DUPN/SWAPN/EXCHANGE, INVALID, undefined | 0, 8, 10, 2, 2, 1, 2, 3, 3, 3, 3, 0, 0 |
| `RE-011-context-memory-log-115` | LOG0..LOG4; KECCAK256; CALLDATALOAD, CODECOPY, BLOBHASH, MCOPY; its other 15 context and block reads (0x30, 0x32-0x34, 0x36, 0x38, 0x3a, 0x41-0x43, 0x45, 0x46, 0x48, 0x4a, 0x4b), POP, GAS | 375; 30; 3; 2 (none of these is spec-dependent) |
| `RE-011-transient-storage-115` | TLOAD, TSTORE | 100 (confirms the stated value) |
| `RE-011-blockhash-create-frame-115` | BLOCKHASH; CREATE, CREATE2 | 20; 0 |
| `RE-011-arith-exp-bitwise-115` | MUL, SUB, SIGNEXTEND, SDIV, MOD, SMOD; ADDMOD, MULMOD; EXP; LT..SAR; CLZ (0x1e) | 5, 3, 5, 5, 5, 5; 8; 10; 3; 5 |
| `RE-011-node115-sstore-journaled-db` | SLOAD; SSTORE | 50/200/800/100; 0 |
| `RE-021-callframe-input-115` | CALLDATACOPY (0x37) | 3 at every spec value in both drivers |

The charge is subtracted before the handler runs, so every handler packet's
gas arithmetic starts from the word that remains after this price. For
`RE-011-arith-exp-bitwise-115`'s question "who writes `+0x1a9`": driver A's
frame initializer, from the same byte that selects the price set (see
Evidence; the flow inside `0x29837a0` is inference).

## Results and limitations

`verify.py`: 6/6 FDEs, 92/92 instructions, 8/8 relocations, 2/2 imports, 4/4
price-run digests, 3/3 reference counts, 96/96 corruption controls rejected;
2/2 vector files regenerated identically; the four price sets, the spec-7
price groups above and the ten spec-dependent opcodes re-derived from the
regenerated builds (2/2 price-claim controls rejected); 11/11 code-byte
controls change the vectors. Rust: 512 executed table builds and 3,000
executed loop runs match; 3/3 dispatch tests and the existing 14 crate tests
pass in debug and release. Mutations: see `mutations.json` (13/13 rule
mutations and 11/11 target-code controls fail the crate). The third dispatch
test composes the validated parts (static charge, then the SLOAD/SSTORE
models of `RE-011-node115-sstore-journaled-db`); it adds no target vectors.

- Handlers are stubs; a handler that sets an action, clears the running flag
  or is a LOG opcode (loop A) is outside the model, as is everything the halt
  routine writes besides the gas word, running flag and status.
- Loop A's clock path is modeled as a closure from the disassembly only; the
  vectors never reach it (counters avoid zero low bits).
- The fork meaning of the four spec sets and the origin of the spec byte above
  the drivers are unknown.
- No component gate is requested.

Next question: which callers enter drivers `0x2962aa0` and `0x29a1290`, where
do they take the spec byte that the drivers load from `[rsp+0xf88]` and
`[rsp+0xd78]`, and which values does the node pass for HyperEVM blocks?
