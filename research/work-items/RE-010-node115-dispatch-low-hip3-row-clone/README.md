# RE-010: HIP3 row clone at 0x23224f0 (partial)

Issue #3924, action-dispatch-low. Base `06873047c6`.
Exclusive target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Static analysis and reconstructed Rust tests
only; neither captured executable was run. No window registration or gate change.

## Observations

The complete FDE is [0x23224f0, 0x232259f), 175 bytes, below 0x51c1890.
The central HIP3 deploy FDE [0x29467e0, 0x2947ff0) calls it at 0x2947b2b.
The scope inventory independently lists this private callee. The verifier checks
both FDEs and the call against the authenticated target.

The input's +16 word is the element count and +8 word the data pointer.
The output stores count, new pointer, count. Zero count returns pointer 8.
Nonempty input allocates count * 56 bytes. Each iteration copies 32 bytes at
+0, four at +32, sixteen at +36, one at +52 and two at +53. Byte +55 is not
written. See target-disassembly.txt; these are observed widths, not recovered
field names or proof that the byte at +52 is a Rust bool.

The two target call operands (offsets 33 and 171) are GOTPCREL fields to
0x64df480 and 0x64df498. Their dynamic RELATIVE entries resolve to
_rjem_malloc at 0x6355830 and alloc::raw_vec::handle_error at 0x141e264.
Independent SpotSend call sites and existing jemalloc/reserve-growth symbol
records anchor their identities. The compiler's corresponding symbols and
GOT entries are checked independently, including relocation kinds and addends.
No alternate/twin body or target operand is substituted into the compiled code.

## Implementation and negative result

main.rs is an independent layout hypothesis using a repr(C) 56-byte row and
Vec::clone. Field names and bool interpretation are provisional. The committed
ordinary build produces **195 bytes**, not 175. It includes a capacity-overflow
error call and coalesces the row into bulk loads/stores including padding.
This mismatch is preserved in records.json and rebuilt.hex. No aligned-byte
score is reported for unequal extents. Two fresh, empty-CARGO_HOME offline
builds must produce identical bodies, relocation records and callee hashes.

The interrupted verifier previously assumed a 175-byte result; its fresh build
failed `compiler extent`. Experiments with an explicit valid-Vec length bound,
manual Clone, an early memcpyopt pass and disabled MIR optimization did not
produce a match. They are not the registered source or a claim about the target
compiler. The retained source uses the requested ordinary release profile.

Seven corruption controls reject five redirected call operands (three compiled,
two target) and two changed body hashes. Offline Python tests reject kind,
symbol, width, addend, offset and destination substitutions on both sides.
Rust tests cover row layout, empty/single/multiple clones and independent storage.
These tests establish candidate behavior only, not target equivalence.

## Reproduce

Python 3 with pyelftools; rustc 1.95.0 (59807616e 2026-04-14), edition 2021,
opt-level 3, thin LTO, overflow checks, 16 CGUs, --emit-relocs;
tikv-jemallocator =0.6.0 and all dependencies use existing vendored paths.
GNU objdump 2.42 supplied the bounded disassembly. Two existing allocator cfg
warnings remain. See offline.log for actual results.

```sh
p=research/work-items/RE-010-node115-dispatch-low-hip3-row-clone
python3 -B "$p/verify.py" --rebuild
TMPH=$(mktemp -d)
CARGO_HOME="$TMPH" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
rm -rf "$TMPH"
python3 -B -m unittest -v tests.test_dispatch_low_hip3_row_clone_115
```

Full handler semantics, row type identity, allocator/error helper equivalence,
unwind/data closure and compiled-byte identity remain open. Next question:
which real row type and clone specialization explains the target's field-wise
copy and absence of the extra capacity guard? This packet adds zero matched
bytes and does not close any full-component acceptance criterion.

Validation: make verify, make reproduce, make catalogue-check and overlap scan
passed. The repository-wide make test was interrupted during its 3,444-file
run; it is incomplete and is not reported as passing. The focused 3 Python
and 2 Rust tests passed. No hosted CI or whole-repository test success claim.
