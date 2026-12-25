# RE-009 · ABCI action status at three node #115 sites

Issue #3923, component `abci`. Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
of `artifacts/node/115/hl-node`. Reference tree
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. Addresses below are linked VAs.
All three ranges are half-open.

## Can one independent Rust implementation reproduce the three callers?

[Engine::execute](state.rs) emits all three complete functions together.
Two fresh rustc runs give identical object text, relocations, local
diagnostic data and unwind records. [records.json](records.json) records
the caller sites, target digests, original symbol names, unplaced
differences, operand bindings, unwind comparisons and negative cases.

| Indexed FDE | Direct call site | Instructions | Raw equal | Equal outside RELA | Fields |
|---|---|---:|---:|---:|---:|
| 0x22ec9b0..0x22ed1ec | 0x270549d | 437 | 2017 / 2108 | 2004 / 2004 | 26 |
| 0x54848e0..0x548519f | 0x5867742 | 455 | 2137 / 2239 | 2131 / 2131 | 27 |
| 0x54851a0..0x5485a5f | 0x5866042 | 455 | 2137 / 2239 | 2131 / 2131 | 27 |
| Total | | 1347 | 6291 / 6586 | 6266 / 6266 | 80 |

The raw bytes in [bodies.bin](bodies.bin) are the unmodified STT_FUNC
sections in table order. Each comparison has exactly one qualifying target
among equal-length FDEs, including the other fast specialization. The
verifier checks the header index and actual FDE, follows the calling
instruction and decodes the entire target body. It separately follows
`roots` relocations to identify the three compiler functions.

## What the instructions establish

* Input word 418 selects the action path. Other values forward the error
  into a reply tagged 15 with its error at +16. The success path uses the
  20-byte key at input +3 and owner at +43. The distinct descriptor arrives
  in r8.
* A usage-map hit skips both other checks. Its singleton path compares one
  20-byte key directly. The multi-entry path hashes the key, then searches.
  A miss consults a tree of 20-byte descriptors using memcmp. If both miss,
  the caller passes the original key to 0x3c3d240. Absence returns 0x36.
* The two fast functions saturate the attempt counter, look up the owner at
  0x3be7e80 and call 0x4228310 with the 12-byte clock, key, envelope nonce
  at +0x148 and a null final argument. Only a word of 418 increments the
  success counter. The slow function delegates to 0x2c766e0. The expanded
  fast layout shifts the map and subsequent state fields by 0xb70, keeping
  the clock at +0x60.
* A present deadline strictly below the nonnegative clock in milliseconds
  charges five times the action weight and returns 0xd0. Multiplication
  and addition saturate. The normal path charges once. Both paths update
  the usage timestamp. Wrapped calls target 0x2c69220, 0x55f4d60 and
  0x55f4760 respectively.
* A present observer triggers [envelope encoding](../RE-009-node115-abci-action-envelope/README.md)
  at 0x38d91b0. The call through vtable +0x20 receives the original key,
  whether the reply tag is 15, and the encoded length. It precedes buffer
  release. The second indirect call form is the register holding memcmp.

## Comparison and limits

Only the four-byte PC32, PLT32 and GOTPCREL operands emitted by rustc with
addend -4 qualify. The verifier compares their positions and kinds with a
separate Capstone decode. For each caller, placing the expected addresses
at these fields reproduces every target byte. Eight relative GOT bindings,
the memcmp GLOB_DAT import, the unwind PLT slot and the destination FDE
hashes are checked. Placement is per caller. Some shared object symbols
correspond to distinct copies of helpers in the linked node.

The object and target have equal unwrap literals, Debug vtable headers and
panic Location records. The build deliberately uses the observed source
path `l1/src/abci/state.rs` and puts the unwrap at line 460, column 78 to
reproduce the diagnostic. Nested pointers are compared through their
relocations. The Debug and destructor pointers refer to the expected roles.
The CIE and FDE comparisons resolve the personality and LSDA pointers
separately. All CFI bytes including padding agree, as do all 60 bytes of
each exception table, including eight call-site entries. Four codegen units
avoid four trailing CFI padding bytes seen in the 16-unit compact fast build.

Field names, enum storage, the non-frozen action, the choice of collection
types and the borrowed versus owned argument boundaries are inferences.
The MIT [wrapped caller](../RE-010-node115-wrapped-action-caller/README.md)
supplies the single-key map hasher model and locked dependency harness.
The [stream caller](../RE-010-node115-stream-action-caller/README.md)
supplies the clock, usage and out-of-line lookup models. Exported Rust
boundaries let LLVM see key lifetimes while retaining GOT calls. The local
fallback models only the key comparison after candidate selection.
External routines, helper bodies, the observer implementation, full error
catalogue, original source layout and whole-node linking remain unresolved.
No component gate is requested. The next question is whether the caller
model also predicts the two fast wrapped callees' complete functions.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
rustc 1.95.0, LLVM 22.1.2 and the locked harness dependencies cached locally,
run the following commands. The first check uses saved object evidence.
The rebuild uses offline Cargo and writes temporary files under `work/`.

~~~sh
p=research/work-items/RE-009-node115-abci-action-status
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_abci_action_status_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

The object command uses `--crate-type=cdylib --emit=obj`, ThinLTO,
optimization level 3 and overflow checks. No executable is linked for
comparison. Rebuild verification permits renaming rustc hash suffixes in
metadata while preserving alias classes. The node is only read as an ELF.

## Evidence

Change types include non-UI reconstruction and tests. [Offline log](offline.log)
records the two builds, four [Rust tests](tests.rs) using synthetic boundaries,
and five Python tests. The Rust tests exercise rejection order, distinct
keys, empty, singleton and multi-entry maps, equality at the deadline,
saturation, observer presence and unwind drop order. The Python tests
corrupt every target byte, field metadata, resolved addresses, unwind
records, local data, GOT bindings and negative object evidence.

[controls.bin](controls.bin) retains complete outputs for six independently
compiled source changes. Changing 0x36, deadline equality, the multiplier,
observer polarity or the order of the slow key arguments produces differences
outside relocation fields. Substituting the inline key for the tree descriptor
changes the function length, so that control has no aligned-byte comparison.
