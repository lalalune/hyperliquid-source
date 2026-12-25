# RE-001 #3925 SubAccountTracker byte-key calls and cleanup in node #115

Vaults, Linux x86-64, ELF virtual addresses. Static offline comparison of
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue revision f9da05f51bbdb6ffc24375b003743eac78660f8a.
Can we predict the two byte-key calls and three switch references of the
short reader without using those operands, and reproduce its unwind path?

Only this packet changes. build.sh compiles both Rust inputs, verify.py
compares the objects and checks mutations, offline.log retains the results,
tests.log retains the five sorted integration test results and MANIFEST.sha256
covers these files and this README. No node execution or registry edits.

## Replay from repository root

Use a fresh work/v7 for the saved ThinLTO objects. Tested with rustc 1.95.0
(59807616e), Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7.

```sh
set -eu
p=research/work-items/RE-001-node115-part-vaults-07-proof
s=src/node115-vaults-field-visitors
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" >work/v7resume 2>&1
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --locked --offline -j2 --target-dir work/v7tests >work/v7tests.log 2>&1
grep '^test .*ok$' work/v7tests.log | LC_ALL=C sort >work/v7sorted
cmp "$p/tests.log" work/v7sorted
python3 "$p/verify.py" >work/v7check
cmp "$p/offline.log" work/v7check
```

make doctor passed. make verify authenticated the artifact and verified
imports, then failed independently in verify_packets.py with
`Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
The pre-existing missing rebuild evidence remains open. No full suite claim.

## Evidence

The assigned single lib.rs has no external dependencies. Its macro models
Vault and SubAccountTracker in text and byte forms with JSON and RMP error
layouts. RE-008-i3925-vaults-field-visitors and the alt placement packet
already cover eight Vault and three tracker bodies. The two integration
units check aliases, unknown keys, truncated input and an adjacent schema.
The reader is a separate MIT reconstruction from the unchanged
RE-001-node115-foundation-seqmap-json-visitors harness. Its l/src/exch.rs
derives Deserialize on user_to_sub_accounts and sub_account_to_master
(SeqMap to a SubAccount vector and to User respectively). The saved object
uses serde 1.0.229 and rmp-serde 1.3.0. The release build stops at object
generation with a no-op linker. No inferred dependency graph is added.

The seed catalogue is empty. The FDE index and byte catalogue led to
node115-json-nbr-18c1e80, [0x18c1e80,0x18c3ede). In contrast to the two
8461-byte raw-equal readers this 8286-byte any_inner has 424 raw differences.
All 7842 bytes outside the 111 four-byte PC32, PLT32 or GOTPCREL fields
match. The log lists offsets, ELF types and signed addends. The five
selected instructions compare every byte using S+A-P for their fields.

* Both PLT32 relocations reference a local derived FieldVisitor section
  identical to all 363 bytes of the assigned crate's local_bytes_rmp.
  Searching .text finds three exact copies. Disassembly of the other two
  readers gives two calls each to 0x2fadfe0 and 0x4801510. Assuming distinct
  local copies predicts 0x1828160 for both 0x18c253c and 0x18c2673.
* Independently searching aligned .rodata with all 468 PC32 relocations
  gives one base at 0x4b85b0. Subtables at offsets 0, 900 and 972 predict
  LEAs at 0x18c1f1e, 0x18c1f6c and 0x18c20cb. All computed dispatch
  labels are instruction boundaries. node115-map-switch-4b85b0 already
  owns this data. Neither these tables nor the helper are new coverage.
* Neighboring frames locate the 84-byte FDE at 0x1094528 and shared CIE
  at 0x103d604. The unique dynamic RELATIVE slot for the registered
  node115-std-5cad7b0 personality predicts the CIE pointer. The unrelocated
  216-byte LSDA occurs once at 0x1aa7fc and ends at the following LSDA.
  The FDE's backward CIE distance and two PC32 references to the registered
  body and unique LSDA explain all 10 raw differences. The shared 32-byte
  CIE has four raw differences and none after placement.
* All 34 call-site records decode within the reader. Both visitor calls
  lie in [607,2139) relative to entry with action zero and a nonzero
  cleanup landing pad at +8140 (0x18c3e4c). The log includes its first
  three matching instructions. Wrong helper placement, four separate FDE
  bit flips, LSDA truncation and a landing-pad bit flip are rejected.

## Candidate and limits

For coordinator review, the reader-specific FDE [0x1094528,0x109457c)
and LSDA [0x1aa7fc,0x1aa8d4) total 300 bytes including trailing padding.
The shared CIE is supporting evidence only. The five fields explain 20
of 424 differing code bytes, leaving 404 in 106 unplaced fields. No full
reader upgrade, new code bytes or gate change. The distinct-copy rule is
a layout inference tested against both held-out calls. Instruction boundaries
and exception ranges do not establish reachability or runtime unwinding.
Next resolve the remaining map-reader calls using independent callee evidence.
