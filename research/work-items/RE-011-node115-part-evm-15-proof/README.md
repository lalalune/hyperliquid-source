# RE-011 #3918 · EVM · 0x0809 callback unwind and ownership

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. Static offline only.
This packet adds a verifier, its log, checks log, this record and a manifest.
No implementation, registry, imported evidence or gate edits.

## Question and prior state

Does the compiled callback have the same unwind program and the same exceptional
edge when the second allocation fails? RE-002-node115-unwind-comparison/open.tsv
lists 38e3b40 as not-built (80 frame bytes, 20 table bytes). The byte catalogue
row node115-evm-l1-block-number-38e3b40 already covers the complete 429-byte
body. The seed catalogue has no literal 38e3b40 hit. The index row 61816
supplies a lookup hint. RE-011-node115-l1-block-number-precompile previously
identified the helper slots and compared code. This packet adds zero text bytes.

The independent source in src/node115-l1-block-number-precompile/lib.rs uses
Alloy primitives and sol-types 1.7.3 for the ABI word, bytes 1.11.1 and
tikv-jemallocator 0.6.0. Its path dependency admission/lib.rs bounds the
input at 2000 and checks the initial gas charge. The locked release profile
uses opt-level 3, overflow checks, one codegen unit and thin LTO. The existing
unit and adversarial tests cover exact gas, input size, endian output and
callback dispatch. They do not exercise unwinding. No allocator failure was
induced. No claim about the original Rust types or crate split.

## Findings

All addresses are ELF VAs. offline.log preserves object hex, ELF relocations,
target record hex, disassembly and helper xrefs. Both fresh builds agree.
The dispatch RELATIVE at 0x646e638 points to 0x38e3b40. Compared with the
Rust object, 385/429 text bytes agree raw and the differences occupy all
44 bytes of the 11 relocation fields. No machine code is changed.

* The .eh_frame_hdr entries on either side locate 0x121f99c and 0x121fa40.
  The preceding record length predicts 0x121f9f0 and the compiled length
  ends exactly at the successor. Both peers independently point back to
  CIE 0x103d604. The next LSDA address minus the object's 20 bytes predicts
  0x2d1288 assuming contiguous packing. The actual middle header entry,
  FDE pointers and table bytes confirm those predictions.
* **69/80 raw FDE bytes, 80/80 with placement checked.** Compare the CIE
  distance at +4, PC32 function at +8 and PC32 LSDA at +17 as signed link
  expressions. All remaining bytes including the entire CFA program compare
  literally. No padding exclusions. The shared CIE matches outside its
  personality reference. The latter resolves via 0x64efa28 to 0x5cad7b0.
  The Rust object uses DW.ref.rust_eh_personality. This is supporting
  evidence only, with no independent personality body or CIE placement claim.
* **20/20 raw LSDA bytes.** Decoded ULEB128 intervals cover exactly
  [0,429). Only [384,400) has a landing pad, at offset 402. The return PC
  minus one selects no cleanup for 0x38e3cba and selects 0x38e3cd2 for
  0x38e3cca. Both calls use the same slot. The first allocation null branch
  enters 0x38e3cb0. On success the pointer goes into RBX before the second
  call, whose null branch enters 0x38e3cc0. The pad saves RAX in R14, passes
  RBX, 32 and zero to the sized free slot, then passes R14 to _Unwind_Resume.
  Inference from object symbols and data flow is that this releases the
  first buffer if the second error handler unwinds. Actual allocator and
  error-handler behavior, including whether unwinding occurs, remains open.
* The negative control changes the actual table to cover [368,384) while
  keeping contiguous coverage, size, action and pad. The decoder must
  identify the first error call instead and reject that specific mapping.

Coordinator candidate for the open unwind row only, one FDE and one LSDA
(100 bytes link-checked, 89 raw). No whole-node or module acceptance claim.

## Replay from the repository root

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU objdump 2.42, native
x86_64-unknown-linux-gnu rustc and cargo 1.95.0. The verifier invokes
cargo +1.95.0 rustc -j2 --release --offline --locked --lib --crate-type cdylib
with the crate manifest, fresh temporary target directories under work/
and -- -C save-temps twice. Only the reconstructed crate's tests run.

```sh
p=research/work-items/RE-011-node115-part-evm-15-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/replayed15.log
diff -u "$p/offline.log" work/replayed15.log
cargo +1.95.0 test --release -j2 --offline --locked --manifest-path src/node115-l1-block-number-precompile/Cargo.toml --target-dir work/e151
```

checks.log retains selected lines from make doctor, make verify and the
test run. Baseline make verify failed in verify_packets on the unrelated
perp_trade_limits.rs digest before packet creation. Validation is isolated
to this packet and crate. No full suite, public PR query or live execution.
