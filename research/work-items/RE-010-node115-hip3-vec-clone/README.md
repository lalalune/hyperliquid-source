# RE-010 #3924 · HIP3 row vector clone at 0x23224f0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c5ea6f6edc. Static analysis only. Addresses are ELF VAs.
The action-dispatch caller is the central HIP3 deploy handler. This
specialization of Vec::clone is registered once under foundation,
dependency rust-alloc. No acceptance gate changes.

## Evidence

The handler [0x29467e0, 0x2947ff0) takes the address of rsp+0xc0 at
0x2947b23 for the result. Its direct call at 0x2947b2b reaches
[0x23224f0, 0x232259f), FDE 0xcffdf0. The [earlier negative comparison](../RE-010-node115-dispatch-low-hip3-row-clone/)
preserves the complete disassembly and the original 195-byte build.
The new probe tests whether field grouping and the valid allocation
bound suffice to reproduce the narrower loop.

The callee reads the count from RSI+16 and the source pointer from
RSI+8 for nonempty inputs. The empty case returns pointer 8. Otherwise
it requests count times 56 bytes. The clone loop moves bytes 0..31
in two 16-byte loads followed by two stores. It stores a dword at 32,
a 16-byte block at 36, a byte at 52 and a word at 53. No write to
byte 55 is present. It returns count, pointer, count in the output.

[rows.rs](rows.rs) models that stride with two initial groups of 16
bytes, a u32, a 17-byte tuple and a two-byte tuple. The safe expression
`rows[..rows.len()].to_vec()` exposes the valid slice bound to the compiler.
No original field names, type identities or source spelling are inferred.

## Two paths to this row layout

On the arm with tag byte 17, take the zero-length branch for the qword
at input +0x88. The two handlers form RSI from input +8 and read its
first qword. A nonnegative word differs from 2^63+7. The subsequent
test leaves the sign flag clear and the conditional move keeps index
5. Both second tables lead to a vector clone returning through RDI.

| FDE | Outer table [17] | Empty path | Nested table [5] | Clone call | Result |
|---|---|---|---|---|---|
| 0x29467e0 | 0x5fe548 → 0x2946ff9 | 0x294759c | 0x5fe590 → 0x2947b23 | 0x2947b2b → 0x23224f0 | rsp+0xc0 |
| 0x5201f30 | 0x91dfb4 → 0x52025dd | 0x5202a57 | 0x91dffc → 0x5203319 | 0x5203321 → 0x5b454c0 | rsp+0xa0 |

The verifier checks both table entries as signed base-relative offsets
and the instructions on these paths. This extends the [arm 11 adapter
analysis](../RE-010-node115-set-sub-deployers-adapter/) to a bounded
path through its excluded nested jump. Other arms, the nonempty path,
negative words and validity of external inputs are outside this check.

With the same row type, replacing the slice conversion by `rows.clone()`
restores a capacity guard and reproduces the 218-byte upper body. Two
builds agree. It has 209 equal bytes, 206/206 outside fields and equal
unwind data. The three GOT operands at decimal 38, 59 and 214 resolve
to the error, allocation and error slots below. This is an independent
check of [an existing window](../RE-010-i3912-action-traits-clone-debug/),
`node115-i3912-traits-5b454c0`. Only the 175-byte body is added.
The different code generation is sufficient to distinguish the builds.
It does not prove the original code used two different expressions.

## Comparison and controls

Two independent rustc object builds agree on the entire symbol,
relocations and unwind frame. Of 175 bytes, 167 match directly.
All 167 outside two R_X86_64_GOTPCREL fields match. Each operand has
width four and addend -4. Both FF 15 opcodes remain in the comparison.
The target slot and its RELATIVE referent are checked separately.

| Decimal offset | Compiler symbol | GOT slot | Target callee |
|---|---|---|---|
| 33 | _rjem_malloc | 0x64df480 | 0x6355830 |
| 171 | alloc::raw_vec::handle_error | 0x64df498 | 0x141e264 |

The slot roles reuse the [SpotSend bindings](../RE-010-node115-dispatch-low-spot-keys/).
The range, CIE and CFA program agree. Neither frame has a personality
or LSDA. No vtable, other indirect edge or literal reference occurs in
the body. Allocator and error helper bodies, final placement, caller
semantics and whole-image identity remain open.

* Substituting an array for the final tuple preserves extent and both
  relocations but changes 14 instruction bytes at offsets 90 through 113.
* A bool at offset 52 is indistinguishable here from a u8.
* The verifier rejects all 393 single-byte changes across both bodies, 13 caller changes
  and six shortened or extended ranges. Rust tests check the layout,
  empty pointer, capacity, independent storage and counts 0, 1, 2, 17, 256.

## Reproduce

Run from the repository root. Python 3.12.3, capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 with LLVM 22.1.2 were used.
[census.py](census.py) adapts the MIT HIP3 key-pair comparison and
uses its locked ad_val_ref harness solely to build the allocator dependency
offline. The probe uses edition 2021, -O, overflow checks, eight codegen
units, ThinLTO and object output. [census.json](census.json) retains flags,
hashes, controls, target bytes, frames and relocation bindings. The original
compiler section is in bodies.bin. No captured executable ran.

```sh
p=research/work-items/RE-010-node115-hip3-vec-clone
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
deps=work/RE-010-node115-evm-handlers/target/release/deps
rustc +1.95.0 --edition=2021 --test "$p/rows.rs" -Ldependency="$deps" \
  --extern tikv_jemallocator="$(echo "$deps"/libtikv_jemallocator-*.rlib)" -o work/hip3-row-tests
work/hip3-row-tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_dispatch_low_hip3_row_clone_115 tests.test_unwind_comparison_115
```
