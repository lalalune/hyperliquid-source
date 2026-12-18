# RE-001 / #11388 / #3929: connector cleanup helper

Component: hyper-fork connector dependency used by the EVM transport task.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed snapshot: `28db14324bba70fec04fd2692ad2adbec7958044`.
Only this new packet is changed. Independent Rust and replay code are MIT.
No third-party source was copied. No target instructions or captured binaries
were executed; the test process executes only the independently compiled Rust.

## Bounded result

Recovered the complete helper at ELF VA `0x2e7bfc0..0x2e7bff4` (52 bytes).
This closes a previously unregistered cleanup callee of the private connector
at `0x2e7c100..0x2e7d609`; it does not reconstruct that entire connector.
`selection.json` retains the focused registry lookup: neither the selected
address nor its parent has a registered comparison at this snapshot. Address searches of existing
README, Rust and Python files found no prior implementation of this helper.
Residual ledgers mention its address but do not provide a reconstruction.
Pending work on other branches is not visible. The previous worker-33
ping-rearm target `0x2e84d00` was explicitly excluded.

## Observations

`target.json` contains exact target bytes, per-range hashes, two focused FDEs
and their CIEs, source-location bytes and two relative relocation records.
The helper FDE starts at `0xd9c45c`; its pcrel sdata4 initial location and
extent agree with the fully decoded body. Both zero-capacity branches, the
return and the external tail call stay within this complete extent.

The helper reads a 96-byte state through RDI. In order:

1. Read word at offset `0x58`. If nonzero, call the GOT slot `0x64df4a0`
   with `(state[0x48], state[0x58] << 5, 0)` in RDI/RSI/EDX.
2. Read word at offset zero. If nonzero, tail-call the same slot with
   `(state[0x08], state[0x00], 0)`; otherwise return.

The shift wraps at 64 bits. The body does not write the input state. RBX is
saved across the first call and restored on both exits. The callback address
is resolved by an actual R_X86_64_RELATIVE record to `0x635de30`.

Two direct calls at `0x2e7d52e` and `0x2e7d54c` are decoded from retained
instruction-aligned windows within the connector FDE. Both pass the stack
object at `rsp+0x278` on unwind cleanup paths. The same connector references
Location `0x645a110`, whose relocation points to
`z_forks/hyper-fork/src/client/connect/http.rs`, line 494, column 21, beside
the `two matching urls` panic. These are ownership evidence for this helper's
use by the private fork, not evidence that the helper itself is a private
source modification. `target.asm` preserves the full helper disassembly.

## Inferences and contracts

The callback is inferred to release an allocation; the first nonzero word
is inferred as a count/capacity of 32-byte elements, and the second as a byte
allocation size. Exact Rust aggregate names and original generic drop type
remain unknown. `connector_cleanup` and `release_block` are descriptive names,
not recovered symbols. The Rust takes a raw twelve-word layout rather than
inventing a source-level connector structure.

For production use, the caller must supply initialized readable state and
valid owned allocations, and the release routine must not unwind or mutate
that state. Tests replace allocation release with a recording callback and
exercise raw integer semantics, including impossible allocation sizes. Large
values and null pointer values are **synthetic trace controls**, not claims
that those states are valid node objects. No memory is actually freed.

## Implementation and comparison

`helper.rs` independently implements the full body. No Cargo graph is needed:
there are no external Rust dependencies. The compiler is rustc 1.95.0,
`-C opt-level=3 -C panic=abort --crate-type=lib --emit=obj`.
The runner is separately compiled at the same optimization/panic settings.
Versions of Python, Capstone, pyelftools and binutils are in `tools.json`.

Both source builds produce the same 52-byte body in different absolute build
paths. It is raw-unequal to the target. The entire body is equal after
normalizing only the four-byte GOT displacements at offsets 25 and 46.
The object has exactly two R_X86_64_GOTPCREL relocations, both for
`release_block`, addend -4. The replay verifies these records, checks both
original target operands resolve to the retained GOT slot, and compares every
other byte. `candidate.asm` retains raw object disassembly and relocations;
`replay.log` retains both unmodified byte strings and hashes. No source bytes
are placed into the target and no candidate machine code is patched.

A bounded Capstone instruction interpreter reads the raw target helper,
models registers and synthetic memory, and records external call arguments.
It rejects unsupported instructions, out-of-fixture reads and bad branch
boundaries, models caller-saved clobbering, and checks stack/RBX restoration.
It does not implement the allocator. The executable Rust runner's ordered
call traces agree on 2,304 cases, including both capacities zero, each alone
nonzero, both nonzero, shift overflow, page-size boundaries and seeded random
words. All twelve words vary to expose wrong field selection.

Controls reject all 52 one-bit-per-byte target corruptions through the byte
comparator, including corrupted normalized operands through slot checks.
Six additional instruction mutations fail trace comparison or structural
checks (two intentionally break branch boundaries). Three separately compiled
Rust mutants change element size, pointer offset and zero-capacity gating;
all produce different traces. These are offline bounded checks, not native
execution of #115 or exhaustive allocation behavior validation.

## Reproduce

From the repository root, with installed rustc 1.95.0, Python 3, Capstone and
pyelftools, without networking:

```sh
python3 research/work-items/RE-001-i11388-w12n33-hyper-connector-cleanup/replay.py
(cd research/work-items/RE-001-i11388-w12n33-hyper-connector-cleanup && sha256sum -c MANIFEST.sha256)
```

The replay requires no arguments. It resolves packet files relative to itself,
compiles only packet Rust into temporary directories inside the packet, and
removes its temporary builds. When `artifacts/node/115/hl-node` exists in the
working directory, it verifies the full digest, precise ranges, FDE/CIE bytes
and relocations against that artifact. Without the artifact it validates the
self-contained focused records and explicitly reports that reduced input mode.
No historical Git objects, source cache, shared crate or changing catalogue
is required for replay.

The same replay was also run from a second absolute directory in an isolated
copy containing only `replay.py`, `helper.rs`, `runner.rs` and `target.json`;
`isolated-replay.log` preserves the result. Each replay itself builds at two
more different absolute paths. The isolated result does not repeat full-ELF
authentication: that was performed by the repository-root replay.

## Validation and limitations

- `make doctor verify`: passed before selection; analysis tools available,
  exact rebuild not ready and Ghidra unavailable.
- `make reproduce`: passed; raw output in `reproduce.log`.
- Root and isolated replay: passed, with identical comparison/control results.
- `make catalogue-check`: failed on the existing stale
  `research/catalogue/byte-coverage.json`; raw output retained. No generated
  files are changed to repair unrelated snapshot drift.
- Packet manifest verification and staged `git diff --check`: passed before commit.
- The broad repository test suite was not run; this packet changes no shared
  implementation/tooling. Its focused test suite is the replay above.

No numerical coverage or acceptance credit is requested; shared gates and
catalogues remain unchanged. Allocator implementation, object construction,
validity of capacities/ownership, EVM-to-connector call-chain integration,
source type identity, complete unwind metadata reproduction and whole-ELF
identity remain outside this result. The next bounded question is to recover
the precise object construction/layout feeding `rsp+0x278` so this helper can
be integrated without inferred field names.
