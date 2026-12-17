# RE-006 #3915 • cancellation ID iterator selection

Component `orderbook`, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VA analysis at base `ea53aa556998863ca617992ff3cab219a432f01f`.
The [state destructor](../RE-006-i3915-user-state-drop/README.md)
indicates two different owning collections. Which iterators are passed
to set construction for each cancellation mode?

## Evidence

| Per-user callers at +0x171 | Complete selector FDE, end exclusive | ECX zero | ECX nonzero |
|---|---|---|---|
| 0x58f43e0, 0x58f49a0 | 0x59130b0..0x5913261 | 0x5346fe0 | 0x53483d0 |
| 0x58f40f0, 0x58f46b0 | 0x5913270..0x5913421 | 0x5346be0 | 0x5346040 |

At +0xd the test of ECX selects between the constructors. Zero branches
to +0x63, reads state +64/+72/+80, forms two cursor records and a
length on the stack, appends the slab pointer at +72, and calls at +0xbd.
Both downstream functions call [the primary collector](../RE-006-i3915-slab-id-collection/README.md)
at +0x42. Nonzero also inspects state +32. Only the minimum signed
64-bit value overflows on negation, selecting the tree at state +40.
Otherwise +0xc7 splits the circular buffer into up to two spans.
The three multiplies at +0x105/+0x10e/+0x118 scale by 224 bytes.
Stores beginning at +0x128 populate the secondary iterator starting
at stack +80. The primary goes at stack +0, followed by a call at +0x19e.
Both tails restore 152 bytes of stack and four saved registers.

These observations support the [Rust projection](state.rs) of the
88-byte state and an iterator draining primary then secondary keys.
The secondary variant tags in its first word use 2 for deque and 3
for absence in the consuming code (0x5b7134d). The consumer at 0x5b71324
skips indices past the slab and tag 2, then takes +240 without the
primary-only exclusion check. These are inferences about the helper
interface. The original type names and row payloads are unknown.
A standard Chain probe gave 433 bytes with the stores reversed
(108 differences outside RELA). Declaring the secondary field first
in a two-source iterator let rustc retain the primary at offset zero
while writing the secondary first. This is a code generation choice.

## Comparison

The verifier uses the MIT build and ELF checks from the primary collector.
Two fresh locked ThinLTO static archive builds with PIE, overflow checks,
256 codegen units and LLVM inline threshold 80 reproduce one 433-byte
STT_FUNC, two PLT32 fields with addend -4 and identical unwind data.
Each selector has 425 equal unplaced bytes. S+A-P at +0xbe and +0x19f
gives **866/866 equal bytes across two distinct FDEs**, zero masked
and zero unmatched. No helper or wrapper receives credit.

The placement hypothesis uses direct calls outside the compared bodies.
0x58ef4f0 and 0x58ef290 at +0x1d1 give the zero-mode pair. 0x58f6d70
and 0x58f73d0 at +0x35d give the first combined constructor. Scanning
all other 468-byte FDEs finds one twin with matching calls and a matching
974-byte child. The search compares every byte except call displacements,
checking resolved direct and GOT addresses instead. The call at +0x2a
must point to a child with the same code and resolved calls under that
rule (0x5b712f0 vs 0x5ba2d60). The pairing is tested by swapping each
constructor independently. Neither selector supplies a displacement.
[windows.json](windows.json) includes those signatures, symbols, all
unplaced differences, target hashes and frame records.

The 24-byte CIE matches as emitted. The 60-byte FDE matches at 0xfb4a24
and 0xfb4a60 after computing the backward CIE distance and PC-relative
function start using the linked record addresses. Neither has LSDA.
Per selector 12 controls cover two constructor swaps, a shifted VA,
five changed bytes including the ends and both fields, a missing or
mistyped relocation, and independent CIE and FDE corruption.

## Replay

From repository root on Linux x86-64, versions in [offline.log](offline.log).

```sh
d=research/work-items/RE-006-i3915-cancel-selector
cargo +1.95.0 test --offline --locked -j4 --manifest-path "$d/Cargo.toml" --target-dir work/selector-tests
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial registration uses the same verifier with `--write` and the
orderbook FDE registrar. At 284e573b13 the indented index fails that
registrar’s compact round trip. The packet preserves two-space indentation
for the index in that case and keeps the registrar’s exact checks and
compact shard encoding. Tests exercise layout, empty trees, bounds,
boolean exclusion, tag 2, duplicate IDs, extremes and wrapped deque
iteration on the projection only. The allocator shim is from the MIT
book-user-sweep packet. The captured program was never run.
No gate change. Full helper, vtable, relocation, section layout and
component identity remain open. Next compare both 974-byte collectors.
