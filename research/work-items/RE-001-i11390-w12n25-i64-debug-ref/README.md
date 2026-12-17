# RE-001 / #11390 / #3929: referenced i64 Debug formatter

Worker 25, wave 12. Component: rust-core / foundation. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base coordinator snapshot: `28db14324` (full revision in validation.txt).
Only this new packet changes. No registry entries, numerical coverage credit,
shared implementation, or full-scope gate is requested.

## Bounded result

The complete FDE at ELF VA `[0x25ead20, 0x25eadd4)` is reconstructed by the
independently authored MIT Rust in `probe.rs`. Both independently compiled
objects agree. All 180 bytes match after five explicit ELF relocations; 160
bytes agree before relocation. No byte masks, instruction substitution,
truncation, or target-byte transplantation is used. The source and target
CFI state transitions agree, including both return paths and the restored
stack rule on the lower-hex branch. `target.asm` retains GNU disassembly (trailing whitespace removed);
`inputs.json` pins the exact FDE/CIE bytes, decoded CFI, helper candidates,
focused index record, and binding records.

This is a complete adapter-body comparison with explicit helper boundaries,
not a claim of full formatting-stack or node equivalence.

## Observations and inference

The function dereferences its input twice, copies the 64-bit value to the
stack, and reads formatter flags at offset 16. Bit `0x02000000` selects lower
hex, ahead of bit `0x04000000` for upper hex; otherwise it calls the signed
64-bit decimal Display helper. Hex conversion shifts logically by four,
looks up one nibble per iteration, and emits at least one digit, including
zero. Negative values therefore retain all 16 two's-complement hex digits.
Both hex paths pass positive=true, prefix `0x`, and the initialized suffix
of a 16-byte scratch buffer to `Formatter::pad_integral`. The helper's
one-byte result is returned unchanged.

The signed type is supported by the decimal GOT relocation to `0x1689590`,
its signed-magnitude instructions, and the retained published Rust symbol
`core::fmt::num::imp::<i64 as Display>::fmt` (mangled primitive code `x`).
The number-debug semantics support rust-core ownership. The original
monomorphized wrapper/type name and its incoming callers remain unknown;
`&&i64` is the independently reconstructed layout, not recovered source text.

The scratch buffer uses `MaybeUninit` and a reverse cursor. For any 64-bit
input the loop writes 1–16 bytes; only that initialized suffix becomes a
string, and every lookup is an ASCII hex digit. The unsafe entry requires
two valid references and a valid formatter prefix. It models the observed
Rust ABI, not a stable public FFI. The minimal `Formatter` struct describes
only fields this adapter reads; it is not the full standard-library layout.

## Relocations, helpers, and unwind gaps

All addresses below are original ELF virtual addresses, not file offsets.
The compiler emits five four-byte relocations, with addend -4:

| Operand offset | Kind | Bound referent |
| --- | --- | --- |
| `0x26` | GOTPCREL | slot `0x64e0bc8` → signed decimal Display `0x1689590` |
| `0x35` | PC32 | lower digits at `0x455d40` |
| `0x62` | PC32 | upper digits at `0x450b60` |
| `0x98` | PC32 | `0x` at `0x4790cd` |
| `0xab` | GOTPCREL | slot `0x64dfa00` → pad_integral `0x167e9d0` |

The replay verifies compiler-owned constant bytes against target data,
actual R_X86_64_RELATIVE helper-slot addends, and the complete body after
binding. These are observed bindings, not held-out address predictions.

The complete 278-byte decimal and 1,265-byte pad_integral bodies are
revalidated against precise retained licensed candidates. Their original
source records and extracted candidate bytes are embedded in `inputs.json`;
no shared registry, changing catalogue, historical Git object, or whole
crate is required by replay. The source records identify the original
standard-library packets, ranges, hashes, and licensed public Rust origins.
Published Rust retains MIT OR Apache-2.0 licensing; new Rust/Python/docs
in this packet are MIT. This packet does not independently rebuild those
two helpers, and does not claim them as new recoveries.

Their target FDE/CIE bytes and decoded rules are pinned and checked. Only
**the new adapter's** CFI is compared against a fresh Rust compilation.
Helper source CFI equivalence remains unproved here. `helper_control_transfers`
records all helper calls and unconditional branches. pad_integral calls
`0x1686260`, a RIP-relative slot at `0x167eab9`, and writer-vtable methods;
its computed jumps and data tables are inherited from prior candidate
work, not independently closed here. The decimal helper calls pad_integral.
Transitive helper/data/vtable closure and actual writer integration remain
open. Mock tests do not establish the full formatter's width/precision or
writer behavior.

## Offline replay and controls

From the repository root, with installed rustc 1.95.0
`59807616e` (2026-04-14), Python 3.12.3, pyelftools 0.33, capstone 5.0.7:

```sh
python3 research/work-items/RE-001-i11390-w12n25-i64-debug-ref/replay.py
```

No arguments are required. Target discovery uses the current directory or
packet ancestors. An isolated copy may set `NODE115_PATH` to the same
read-only artifact. No target code is loaded or executed. Rust builds use
`rustc --edition=2021 -O --emit=obj probe.rs`; tests use
`rustc --edition=2021 -O --test probe.rs`, then the freshly built test binary.
Build outputs live in a temporary directory inside the packet and are removed.
The same three necessary source/input files were replayed from a different
absolute path and working directory; `path-check.json` records the result.

20,804 checks cover zero, signed extrema, both sides of all powers of two,
powers of ten, deterministic pseudorandom inputs, both hex modes, decimal,
both flag bits together, irrelevant bits, and both helper success/error
returns. Test helpers assert the selected branch, signed decimal value,
exact hex string against standard Rust formatting, positive sign, prefix,
exactly one call, unchanged input, and unchanged formatter fields. The
adapter's tests execute its independently compiled source, not the target.

Negative controls reject every single-byte corruption of the 180-byte bound
body, five wrong relocation bindings, wrong CFI stack height, truncated
extent, and four compiled semantic mutations (flag, upper digit table,
logical shift, prefix). The shift mutant increases the shift count, keeping
writes within the 16-byte scratch buffer. All controls remain enabled on
every replay. `replay-result.json` preserves raw comparison and test output.

## Validation and limits

`make doctor verify` passed on the coordinator snapshot; doctor reports
analysis ready, exact rebuild not ready, and Ghidra absent. `make reproduce`
passed; its original inventory/authentication output is in `reproduce.log`.
`make verify` passed again. `make catalogue-check` failed on the unchanged
`research/catalogue/byte-coverage.json` (stale catalogue). The supplemental
3,221-module `make test` run was intentionally interrupted and is not passed;
its partial raw output is retained in `test.log`. All packet controls remain
enabled and passed. `validation.txt` records the exact statuses. No captured node or visor
execution, network request, service, external message, or shared edit occurs.

Selection checked all current root/sharded byte-window records: no registered
window overlapped this FDE. Existing residual ledgers and direct-call indexes
contain the address but no recovered implementation. Prior u128 adapter
`0x5bdb6d0` and reserved addresses were excluded. Initial candidate builds
were 55 bytes (public Debug delegation), 761 bytes (initialized scratch
buffer), and 183 bytes (bounded index cursor); none was counted or retained
as a match. The final uninitialized reverse-cursor implementation is 180 bytes.

Next question: establish source-CFI and transitive writer/table closure of
the retained pad_integral helper, then validate an actual formatter caller.
This packet leaves that work and all whole-node acceptance requirements open.
