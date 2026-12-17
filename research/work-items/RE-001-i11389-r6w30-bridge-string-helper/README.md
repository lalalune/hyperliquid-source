# RE-001 #11389 #3929: bridge reader first-field Expected formatter closure

Component allocation: bridge. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9e` (coordinator/w10 snapshot). Prior worker result:
`644e3734dc3ce621ed0bf10bc741f8ebf18d3e3b`.

## Question and scope

Follow the twelve previously selected bridge-allocation sequence readers' first
`visit_u8` call to its Expected vtable and reconstruct its complete formatter.
The former packet resolved the readers' invalid-length Expected vtables; this
packet follows a different, nested invalid-type path. It does not repeat that
closure or claim these shared serde methods as newly discovered node functions.
Existing `RE-002-node115-serde-core-visitor-defaults-census` and linked serde
packets already catalogue formatter identities. The incremental evidence here
is the explicit twelve-reader to three-helper to three-vtable path, with a fresh
Rust rebuild, full extents and failure-propagation controls.

The prior packet is absent from the supplied tree, but all 15 of its input pins
still match. `prior-inputs.json` and `prior-results.json` are byte-for-byte Git
exports from the prior commit, retained unchanged. No prior result was rebased,
rewritten or awarded fresh coverage. The source harness/lockfile pins are
checked on every replay; ownership remains the prior bridge research allocation,
not proof of concrete generic types or exclusivity to bridge.

## Observations

Coordinates are ELF virtual addresses. Each reader's direct call displacement
at offset 110 reaches a full 114-byte FDE. Its LEA displacement at offset 35
selects the following Expected vtable:

| Reader group | `visit_u8` | Vtable | Complete method |
| --- | --- | --- | --- |
| `18782c0,1878550,1878cc0,1878f50` | `0x264a960` | `0x6436610` | `[0x26a1570,0x26a1589)` |
| `2fff3a0,2fff8a0,3000760,30009f0` | `0x3809440` | `0x646d790` | `[0x38dbca0,0x38dbcb9)` |
| `484ca30,484ccc0,484d1c0,484d930` | `0x5891f90` | `0x64b4fd0` | `[0x5942330,0x5942349)` |

All vtable headers are `(drop,size,alignment)=(0,0,1)`. The method at offset 24
is backed by an actual ELF R_X86_64_RELATIVE relocation. All three method FDEs
are exactly 25 bytes. They forward the literal at `0x459940`, eight bytes
`a string`, to formatter write slot 24. The caller-provided sink's return value
is forwarded by the tail jump, without a replacement success value.

`results.json` retains full raw helper/method bytes, vtable bytes, relocation
slots and path records. `visit_u8_helpers.asm` and `formatters.asm` retain bounded
objdump output. No target bytes are installed as executable reconstruction.

## Independent Rust comparison

`formatter.rs` independently expresses `Formatter::write_str("a string")`.
Licensed serde_core `src/de/impls.rs` supplies supporting attribution:
`StringVisitor::expecting` uses this contract. It is pinned, not copied here.
The public-dependency method contract does not establish private node types.

Replay builds with rustc 1.95.0 (`59807616e`, 2026-04-14), edition 2021,
opt-level 3, ThinLTO, one codegen unit and linker export of `expected_string`.
It reads the complete ELF symbol and verifies its FDE; two independent compiler
invocations must produce identical function bytes. It does not execute this
comparison executable. Only the independently authored Rust unit tests execute.
No Cargo dependencies, network or captured target execution are required.

All three source/target comparisons have 21/25 raw-equal bytes. The sole
normalization is the four-byte RIP-relative literal displacement at offsets
14..17. Both source and target destinations are independently dereferenced and
must equal the eight-byte literal. This is decoded-operand normalization of a
linked executable, not a claim that ELF source relocations were retained. No
other opcode, length, method slot or data is masked. These are normalized full
function matches, not raw identity or whole-ELF equivalence.

The initial non-LTO object was 21 bytes, calling `Formatter::write_str` through
a GOT entry. `non-lto-negative.json` preserves that rejected full body. ThinLTO
inlines this helper and yields the target's complete 25-byte shape. This does
not establish the node's global build options.

## Replay and validation

From repository root (Python 3, pyelftools, installed rustc 1.95.0 and linker):

```sh
python3 -B research/work-items/RE-001-i11389-r6w30-bridge-string-helper/replay.py
```

No required arguments; also works from the packet directory. Temporary rebuild
outputs stay inside this packet and are removed. Saved results must match.
Two Rust tests check exact output with default/width/zero-precision/Unicode-fill
options, exactly one sink write and propagation of sink success or failure.
Twenty-nine controls reject each of 21 unmasked instruction-byte corruptions,
truncated/extended function bodies, changed/truncated literals, a missing method
relocation, interior method pointer, shifted vtable and negative read length.
These are offline structural/contract controls, not target behavioral execution.

Validation logs are retained alongside the packet. No coverage registration or
milestone changes. See final check logs for repository-wide failures; an
unrelated pre-existing packet digest mismatch is not repaired by this increment.

## Limitations and next question

The 114-byte `visit_u8` helpers are path evidence, not freshly reconstructed
functions in this packet. Their other formatting arguments, allocating error
constructor, other reader callees, generic types and formatter sink
implementations remain open. The known `VoteTrackerInner` versus
`RawSignatureTracker` diagnostic mismatch remains. No full bridge, full reader,
recursive helper closure or whole-node equivalence claim is made.

Next: compare the remaining invalid-type formatting arguments and constructor
calls from these three 114-byte helpers against compiled source referents,
retaining differing addresses and type/diagnostic mismatches.

## Recorded check outcomes

- `make doctor`: passed (`doctor.log`); Ghidra and rustc 1.94.1 unavailable,
  neither required by this static/rustc-1.95 replay.
- `make verify`: failed (`verify.log`) after target/signature/import checks passed:
  pre-existing `Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
  This failure was reproduced before any packet edits and left untouched.
- `python3 -B -m unittest -v tests/test_alt_state_decoders_115.py`: 62 passed
  (`focused-tests.log`).
- `make reproduce`: passed (`reproduce.log`).
- Root and alternate-working-directory replay: passed; two Rust tests and 29
  corruption controls each (`replay-root.log`, `replay-packet-cwd.log`).
- Packet SHA-256 manifest and staged `git diff --check`: passed before commit.
