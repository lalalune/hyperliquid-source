# RE-001 #3906: complete elapsed-wrapper ABI and incoming ownership

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (`refs/remotes/coordinator/w10` at branch creation).
Independent MIT Rust and static ELF analysis. No captured execution.

## Distinct gap

[Foundation-18](../RE-001-node115-part-foundation-18-proof/README.md) already
proved the sampled elapsed arithmetic. Its experimental Instant wrapper was
95 bytes and lacked both direct helper calls; native ABI and incoming ownership
remained open. This packet reconstructs the complete caller boundary with both
helper calls, native field offsets, call ordering, and unwind propagation. It
also resolves nine incoming slot calls across six FDEs. The arithmetic itself
is prior evidence, not a new finding.

The former worker lock-init commit `27bbf9123cf5d98cd87ef1b61ea084be007feefc`
is preserved in Git; its directory is absent from this coordinator snapshot.
It was inspected through `git show`, not overwritten or re-claimed. Searches
of current packet READMEs found only foundation-18 addressing `0x15642f0` and
no prior description of these nine call sites. The seed catalogue is empty. Current byte-window shards contain no interval
overlapping this 165-byte caller; the foundation catalogue assigns time/shared
runtime utilities to RE-001.
Existing broader caller reconstructions supply context, not new caller identity.

## Binary observations and ownership

All addresses are ELF virtual addresses, exclusive ends. The complete actual
FDE is `0x15642f0..0x1564395`, 165 bytes and 42 instructions. Replay parses
`.eh_frame`, decodes the complete body, traverses every instruction in its CFG,
and records its file offset, body hash and edges. Original instructions and
bounded incoming slices are in `target-disassembly.txt`; complete containing
FDE hashes and census lines are in `observations.json`.

The wrapper receives start seconds in RDI and nanos in ESI. Clock call
`0x1564301 -> 0x5c842e0` receives ID 1 and returns seconds/nanos in RAX/EDX.
At `0x1564324 -> 0x5c84210`, RDI points to the output, RSI to the new sample,
and RDX to the saved start. Result offsets are tag +0, seconds +8, nanos +16.
The caller tests only the **low byte** of the tag, even though the known helper
writes a qword 0 or 1. Its nanosecond conversion uses signed `cvtsi2sd` of a
dword; valid helper fractions are nonnegative and below one billion. These
ABI distinctions are tested separately from valid timestamp semantics.

RELATIVE slot `0x64e1230` points to the wrapper. Complete GNU linear `.text`
disassembly finds these references and no direct call/jump to its entry:

| Containing FDE | Calls through slot |
| --- | --- |
| `0x28cd7a0..0x28d8ac4` | `0x28d237e` |
| `0x2accee0..0x2ad0db0` | `0x2acea6c`, `0x2acf17a` |
| `0x2ad0db0..0x2ad4db7` | `0x2ad2a75`, `0x2ad314d` |
| `0x538cd30..0x5397b4d` | `0x53917ec` |
| `0x5397b50..0x53a296d` | `0x539c60c` |
| `0x5a64aa0..0x5a69c05` | `0x5a695f3`, `0x5a69661` |

Each call is independently reached by decoding from its containing FDE start.
The FDEs at `0x28cd7a0`, `0x538cd30` and `0x5397b50` are associated with vote-global work
by existing location-edge and parser packets; the two adjacent pollers appear
in gossip/pending-receive packets. These are contextual labels, not recovered
source symbols or ownership established solely from strings.

In `0x5a64aa0`, a fresh clock ID 1 sample at `0x5a695ce` is preserved in
R14/EBX across the call through `0x64e6f68`. The first elapsed site consumes
that pair and stores its double at stack +0x350. The second instead loads
seconds/nanos from object R13+0x598/+0x5a0 and stores at stack +0x358.
Thus these are distinct timing origins, not two conversions of one saved
sample. The producer of the object's start remains unresolved. The replay
retains the full first sequence as a bounded original slice.

## Independent Rust and actual comparison

`helper.rs` has explicit `repr(C)` Stamp (16 bytes) and Difference (24 bytes)
layouts and Rust-call-ABI declarations. It calls a clock boundary, then the
subtraction boundary, handles the low-byte tag and converts the result. The
extern names are independently chosen contract names, not recovered symbols.
`probe.rs` executes only new Rust with recording mocks; no clock is read.

Two sequential rustc 1.95.0 object builds use `--edition=2021 -C opt-level=3
--crate-type=lib --emit=obj`. The complete candidate is **149 bytes versus
165 target bytes**. Both builds agree in complete code and relocation records.
This is an extent mismatch: no truncation, masks, normalized-byte score or
identity credit. The candidate uses two GOT calls where the target calls
directly, different register/block choices, and a branchless final filter.
All four compiler constant pools agree exactly with the target's unsigned
conversion exponents/biases, billion divisor and positive infinity. Actual
compiler relocations and original disassembly are retained.

392 deterministic ABI/result vectors cross tag classes (including 256/257),
u64 magnitude edges through MAX, binary64 rounding boundaries, and dword
fraction edges through MAX. Python independently computes expected binary64
bits; recording mocks verify ID, argument direction, preserved start values,
and clock-before-difference ordering. Invalid helper output classes are
explicit boundary controls, not values reachable from normalized timestamps.
Layout assertions and two mock-unwind cases cover both call boundaries.
Six separately compiled mutants must fail: clock ID, argument reversal, tag
width, fraction signedness, divisor, and signed seconds conversion.

165 below-image-hash byte flips and two extent controls check **evidence
integrity**, not behavioral equivalence. All target instructions are frozen;
the behavioral controls operate on independently compiled source. Neither
constitutes target differential execution.

## Replay and verification

From repository root, no required arguments; also works from the packet:

```sh
python3 research/work-items/RE-001-i3906-foundation-ownership-elapsed-abi/replay.py
(cd research/work-items/RE-001-i3906-foundation-ownership-elapsed-abi && sha256sum -c MANIFEST.sha256)
```

Requires Python, Capstone, pyelftools, GNU objdump and rustc 1.95.0. No Cargo,
network, target invocation or parallel builds. Builds go into unique ignored
`work/` directories. Replay rechecks the complete reference census and original
observations without changing tracked files. `--record` is authoring-only.
Tools and fixture hashes are recorded in `observations.json`.

`make doctor` passed. `make verify` authenticated binaries/signatures/imports,
then failed in `verify_packets` with the existing error:
`Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
That file and its prior packet were not changed. Exact offline replay and
repository check outcomes are retained in `offline.log` and `validation.txt`.
The initial census check also matched the entry instruction address as an
operand reference. `initial-check-failure.txt` preserves that failure; the
replay now searches only the instruction/operand portion after the colon.
Full suite/catalogue remain coordinator-owned; no gates or registries changed.

## Remaining gaps

Complete compiled identity is still unresolved. Helpers are mocked and their
bindings do not prove their implementations, clock failures, actual unwinding,
or scheduling. Source type names and memory layout provenance remain inferred.
The linear direct/RIP census does not recover runtime-computed pointers or
prove every byte in `.text` is code. Larger enclosing functions are context,
not new reconstructed bodies. No full-component denominator or gate claim.
Next reconcile the two direct-call lowerings and final filter's code generation,
then trace the object timestamp producer for the second measured interval.
