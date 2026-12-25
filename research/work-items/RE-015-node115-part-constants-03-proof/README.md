# RE-015 #3909 | Global scheduled observer initializer on node #115

Can the scheduled-factor crate reproduce the caller which preserves the
configuration-scaled product and sets two leading payload words?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue base `91fcc29cc492e69603a187bfca572386dc39fd7f` plus
this change. All coordinates are linked ELF virtual addresses. The static
reference is RE-015-scheduled-observer-115 in that tree. No inferred source
was used. The crate has no third-party dependencies. Its lib.rs and two
integration tests already cover the lookup, floating-point edges and emulated
selector vectors. The catalogue has 89/89 selector bytes at 0x15474d0 and
the table at 0x4671d0. Neither windows nor extent_mismatches intersects
[0x15d86b0,0x15d8722) in the base byte catalogue. The seed list is empty.

## Change and candidate for coordinator

The new scheduled.rs provides the normal-return initializer and a compact
value projection. lib.rs shares the multiply and normalize operation with
observer_value. probe.rs instantiates that same generic initializer over
a 608-byte observer with a 592-byte opaque tail. The external constructor
stays unresolved. values.rs runs only the independent Rust projection.
verify.py compares its 79 results to the selected ELF doubles times 0.1,
checks both model boundaries, and compares the probe object to the ELF.

Candidate for constants at the foundation observer interface, initializer
0x15d86b0, 114 bytes. The raw relocatable object differs in 16 bytes.
All 98 other bytes agree and all four signed disp32 equations agree,
giving 114/114 under independent placement with no masks. No registry
or milestone edits. offline.log contains the actual object and target
hex, relocations, disassembly, helper edges, FDEs and controls.

## Observations

The RELATIVE entry at 0x64f0428 supplies the entry VA. The indexed FDE
at 0xcbb170 encodes the same start and size. Linear decoding from entry
consumes the full extent with two calls, no jumps and a final ret. Stack
space is 0x268. The call at 0x15d86de receives the stack temporary,
esi=1, the label and length 29, and xmm0=0.1. On return, stores at
0x15d86e4 and 0x15d86f7 set the first two words to 1 and the bits of
3.0. The byte at output +0 becomes zero and memcpy copies 0x260 bytes
to output +8. The caller leaves the product at payload +0x218 intact.

The comparison derives destinations before decoding this caller.

* The object's 29-byte literal occurs once in .rodata at 0x469bb4.
* Four places contain the eight bytes of 0.1. The keyed poll path loads
  the same value at 0x15ed4bd from 0x4593e0. Using this peer's pooled
  constant predicts the global initializer's displacement.
* The same poll FDE calls through 0x64e1020 and 0x64df508. Dynamic
  relocations bind these to 0x1548bb0 and the memcpy import. The
  constructor calls the selector through 0x64e1008 at 0x1548cb6,
  multiplies at 0x1548cc2 and stores the normalized value at 0x1548dd2.
  The selector's indexed load uses the table at 0x4671d0. The existing
  scheduled-observer packet supplies the intervening normalization analysis.

The verifier evaluates destination + ELF addend minus field VA directly
against each signed field. It never rewrites either comparison input.
A separate corrupt copy flips a bit of the 3.0 immediate. A second test
substitutes an equal-valued constant at 0x457668 in the placement model.
Each fails at exactly its affected position. The shared CIE matches 24/24.
FDE range, augmentation and CFA instructions match over 32 bytes.
The object FDE is 48 bytes versus 44 linked. It has four extra trailing
DW_CFA_nop bytes. Length, CIE distance and initial PC are layout fields
excluded from that 32-byte comparison. No whole unwind identity claim.

## Inferences and limits

Option<f64> and a bool argument are layout-compatible interpretations.
The meaning of the 3.0 setting and the original Rust types remain open.
The compact projection assumes successful construction with ordinary
binary64 arithmetic. Only the probe uses the full-sized tail. Out-of-range
None is a research boundary. No native rejection is implied. This does
not reconstruct the constructor, runtime memcpy binding, callback scheduling,
locking or publication. A next step is to trace reads of the two leading
words in the shared record path. No captured code was executed.

## Replay

From the root with the authenticated artifact and work/index/node-115-fde.tsv
present, run the following. Rust 1.95.0 x86_64-unknown-linux-gnu, LLVM 22.1.2,
edition 2021, -O for both probe and projection. verify.py records the exact
rustc invocations and prints the analysis library versions. tests.log keeps
the sorted test names from the offline Cargo run.

```sh
p=research/work-items/RE-015-node115-part-constants-03-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --target-dir work/c03-target --manifest-path src/node115-scheduled-factor/Cargo.toml >work/c03-tests 2>&1
grep '^test .* \.\.\. ok$' work/c03-tests | LC_ALL=C sort | diff -u "$p/tests.log" -
python3 "$p/verify.py" >work/c03-replay
diff -u "$p/offline.log" work/c03-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

The initial make verify attempt timed out. A longer retry reported a
pre-existing digest mismatch for src/exchange/src/perp_trade_limits.rs
in RE-008-i3919-order-batch-emulation-115. Upstream refreshed that record.
On the base above, make doctor returned analysis_ready=true and
exact_rebuild_ready=false. make verify passed for the existing 15,981
manifests before staging this packet manifest. The packet self-check is
separate. All eight Rust tests passed.
Focused Cargo tests, catalogue overlap check, verifier replay and manifest check repeated on b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e plus this change.
