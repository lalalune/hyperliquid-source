# RE-010 #3924 • Does the first check pass ownership to the second?

Action-dispatch on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 78d456b01757774567b8f2d2067083a39547c2b2. Static
ELF VAs and synthetic Rust only. Before this check the parent retained
call order and reducing flags. The new comparison binds the two paths
to result, user, selection and reply offsets across all 92 entry FDEs.

## Reproduce at repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/freeze-handoff
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/check.py" > "$q/offline.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test freeze_handoff --test replies --test handler_admission
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3, Capstone 5 and rustc 1.95.0. rust.log starts at the
first test executable. 1 new integration test, 4 reply tests and
107 handler tests passed. No new compiler window or gate requested.

## Evidence

calls.json preserves the complete unmasked spans from entry (the four
argument setups immediately before the first call) through the second
call, and from rejection through the tag store. start/end give each
full FDE checked against ../calls.tsv. result, user, owned and selection
are RSP displacements. context and reply identify source/base registers.

* At arm 0, 0x2c11513 calls 0x2c202b0. The word at RSP+96 is tested
  against 418. Equality copies the user from RSP to RSP+32 and calls
  0x2c206b0 at 0x2c1154c with the selection still at RSP+208.
* Inequality jumps to 0x2c11566 and transfers seven 16-byte chunks from
  RSP+96 to RBX+16 before writing 15 at RBX. Only the active error
  fields have semantic meaning. The same offset relationship holds for
  all 92 callers. Four mutations per caller change the sentinel, branch
  destination, load displacement or reply tag. All 368 rejected.
* freeze-flow establishes the first check's 0x16e rejection. Entry 366
  in all three converter tables targets +0x9a. The existing
  RE-010-node115-action-error-replies and action-wire-error-display-115
  packets establish the flagged Display arm and 29-byte literal at
  0x7ddf75. The Rust test passes the actual Admission rejection through
  static_error_reply for flags 0, 1 and 255. Arm 35 and arm 37 both
  reject a frozen second token after two overrides. Freezing only the
  original and intermediate keys admits the effective address.

## Limits

Normal ABI and valid selections assumed. The copy and control edges
are observed. Ownership transfer is inferred from the existing consuming
class model. No claim about allocation lifetimes, unwinding, runtime
initialization, end-to-end serialization or byte identity. The test
connects the two APIs explicitly. Next trace selection destruction
after the tag store, including empty selections and nonempty trees.
