# RE-010 #3924 · SetReferrer in the second timed router

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Non-UI static proof
for action-dispatch. Changes are confined to this packet. The verifier rebuilds
the existing MIT caller, independently places it with GNU ld, checks the CFG
and compares its compiler unwind data. Logs retain the code, relocation
records, xrefs, controls and selected Rust test output.

## Candidate for the coordinator

The catalogue row `node115-fp-action-dispatch-name_stamp_handler-532ebc0`
covers 0x532ebc0..0x532ec75. The original
[packet](../RE-010-node115-name-stamp-532ebc0/README.md) already reported
placed equality using the observed slot. Its registered count is 177/181.
This replay derives both placements outside the compared body and produces
181/181 raw linked bytes with no masks. Consider upgrading that row by four
bytes and identifying it as SetReferrer. No new extent or gate is claimed.
The core row remains 2,522/2,601 raw, with 79 differences across the
[existing 22 relocation fields](../RE-004-node115-set-referrer/README.md).

## Observations

* Actual .eh_frame parsing and contiguous instruction decoding delimit the
  selected ranges. At 0x55faad8 the timed router subtracts 0x86. For 0xa0
  the unsigned conditional move selects index 26. Signed table entry
  0x927ce0 relative to 0x927c78 reaches 0x55fb74e. The arm advances the
  payload by eight, copies 20 user bytes and calls the candidate at 0x55fb771.
* Two separate registered [SetReferrer callers](../RE-001-node115-linked-dispatch-20261217/README.md)
  at 0x23853b0 and 0x532ec80 each have one RIP-relative call. Both yield
  0x64e50b0. Its unique RELATIVE record resolves to 0x3c17590. Only that
  peer-derived slot and the router-derived start enter the linker script.
  The compiler emitted GOTPCREL at +75 with addend -4. The linker allocates
  the helper slot and writes the displacement. No target code is copied into
  linker inputs. The small shared ELF uses GLOB_DAT for the external symbol.
  Its loader binding differs from the node's local RELATIVE binding.
* All 46 caller instructions lie on three acyclic paths. Length >=101
  bypasses the call and writes 0x158 plus the header pointer. Otherwise
  context +0x1348 and a pointer to the 12-byte copy from +0x60 reach the
  helper. Word 0x1a2 selects byte 14. Other results copy 112 bytes then
  use byte 15, shared with the length failure.
* Separately, the rustc object CIE matches all 24 bytes. The 44-byte FDE
  differs at seven offsets in the CIE reference and initial PC. The object
  points back to its CIE and carries PC32 against the handler section.
  The target resolves to the peer CIE and router-derived start. The other
  36 bytes match including both epilogue CFA transitions. The window link
  discards unwind sections. This is a structural FDE comparison.

## Interpretation and scope

The switch, two peer bindings and the [core's state evidence](../RE-010-node115-set-referrer-source/README.md)
identify the old name-stamp fixture's external function as referral assignment
and its stamp as time. These names and types are inferred. The fixture's
ext.rs is an opaque ABI stand-in. Its behavior is excluded. Linking only
the handler object initially failed on a hidden allocator symbol from the
fixture's main. Supplying the crate's own codegen units resolves it.

The real no_std lib.rs uses alloc maps and the local node115-daycount-date
crate for Moment validation. The shared selection.rs already checks tag 26
length and accounts.rs projects quota and history into this core. No duplicate
wrapper was added. The integration test exercises self, missing, quota,
success and already-set outcomes and history writeback. The core contract
tests include the 8,000-case independent calendar/state fixture. These tests
exercise project Rust only. Physical map layout, complete router behavior,
original types, full build and runtime equivalence remain open.

## Replay from root

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-10-proof
mkdir -p work
make doctor >work/d10 2>&1
make verify >work/v10 2>&1
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=$PWD/work/test10
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-set-referrer/Cargo.toml
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-set-referrer/Cargo.toml --release
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission names_and_referrals_share_state_across_actions -- --exact
python3 "$p/verify.py" >work/replay10
cmp work/replay10 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Seven low-bit controls corrupt the real table word, helper addend, CFA
instruction, initial PC, CIE reference, threshold and call field separately
after authentication. Each must fail its own comparison. No captured
instructions are run. The original doctor and verify summaries in tests.log
precede packet creation. Inventory and generated catalogues are unchanged.
