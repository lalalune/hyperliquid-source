# RE-004 #3908 · #115 Decimal96 conversion caller

Tested base `572e03b117fd1e41787b7f2e5fb08e672868310d`, Linux x86-64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline analysis only. No captured code ran.

## Candidate for the coordinator

Upgrade existing foundation dependency row `node115-ovf-vendor-5c44b40`
(rust_decimal 1.36.0, MIT, ToPrimitive::to_f64). The overflow census
registered 637/669 equal raw bytes. The fresh object matches its unlinked
body digest. All 629 bytes outside relocation fields agree. Independent
placement predicts all 40 field bytes, including 32 previously different
positions. This accounts for 669/669 with zero ignored bytes, zero new
extent and zero new helper credit. No registry, gate or source changes.
The packet adds a verifier, differential Rust driver, raw log and checksums.

## Observations and placement assumptions

* The indexed FDE at 0xfde194 points back to the zR CIE at 0xca6ed8.
  Its signed PC-relative start and range give [0x5c44b40,0x5c44ddd).
  Traversing both conditional successors, direct jumps and ordinary call
  fallthroughs visits all 166 decoded instructions with 21 direct branches.
  The final call reaches the multiplication overflow panic. The seed list
  is empty. The round leaf at 0x63efe40 already had 113/113.
* The seven GOTPCREL fields name six distinct helpers. The verifier binds
  those names by role to existing exact rows, checks their full registered
  bodies and finds a unique R_X86_64_RELATIVE slot per destination in .got.
  In particular the two calls through r13 share the signed conversion load
  at 0x5c44d15. The call at 0x5c44db3 uses round after __powidf2.
  The unsigned conversion binding uses the earlier RE-004 published
  artifact and numerical proof. Helper names are inferred from those
  independent contracts and compiler symbols, not recovered ELF names.
* For PC32 the double sign mask occurs once at 16-byte alignment.
  Binary64 ten has 17 aligned copies. Assume the same pooled literal as
  GCC's .LC138 in the separately placed RocksDB ComputeCompactionScore
  row. Its two linked fields at 0x5f7e9d7 and 0x5f7eade independently
  agree on 0x4593e8. The verifier checks the full registered peer body
  and both displacements against its prior link record. Choosing 0x466ab8
  instead fails despite identical data.
* The compiler Location has an absolute R_X86_64_64 path relocation.
  Remapping only the toolchain source prefix to /rustc/<rustc commit>
  gives one matching relative pointer, path, length, line 1305 and
  column 5 in .data.rel.ro at 0x64c1070. No caller operand selects data.
* For each field the verifier computes little-endian signed S+A-P with
  S the chosen slot or data address, A the ELF addend and P the field VA.
  It compares separate slices without writing linked code. Only then
  does it inspect caller xrefs. Capstone 5.0.7 reports disp_size 2 for
  the prefixed xorpd. Its displacement offset, remaining four bytes,
  signed decoded value and PC32 agree. An opcode bit flip and one bit
  flip in each of ten input displacements all fail the same comparator.

## Rust boundary and limits

The assigned crate's lib.rs implements the dependency-free logical
Decimal96 constructor, split quotient/remainder conversion and power_ten.
tests/conversion.rs checks rational fixtures and scale guards.
tests/adversarial.rs checks signs and coefficient/scale boundaries.
check.rs compares both the crate and freshly built vendor method to
RE-017-node115-decimal96-source's 3,632 fixtures. from_parts clears zero
sign, so the driver explicitly sets it again. The 28 scaled negative zeros
survive, while scale zero converts to positive zero.

The older vendor census build1 graph failed offline on missing arc-swap.
The locked exchange graph builds the checked-in vendor with arrayvec
0.7.9 and num-traits 0.2.19 (autocfg 1.5.1). Its default no-std build
has an fmod relocation and differs. The verifier enables the std cfg
only for rust_decimal via cargo rustc and enables overflow checks.
This is a bounded codegen experiment. It does not establish production
features, transitive std selection, unique crate version, whole-library
identity, unwind byte identity or compiler identity for the logical crate.
No parser, malformed flags or downstream factor acceptance claim follows.
The fixtures test rebuilt software, not native runtime outputs.

## Offline replay from repo root

Use Python with Capstone 5.0.7 and pyelftools 0.32, GNU ar and Rust 1.95.0.
verify.py contains the exact build flags, temporary paths under work/
and driver invocation. offline.log includes the raw object in hex, ELF
fields, helper digests, disassembly, differences and controls.

```sh
make doctor
make verify
p=research/work-items/RE-004-node115-part-assets-07-proof
for opt in '' '--release'; do
  cargo +1.95.0 test --manifest-path src/node115-decimal96-conversion/Cargo.toml --target-dir work/a07/tests --offline --locked -j2 $opt
done
python3 "$p/verify.py" >work/assets07-replay.log
cmp "$p/offline.log" work/assets07-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Both test profiles passed five integration tests each.
Repository verify exited 2 in verify_packets on an unrelated digest
mismatch for src/node115-agent-erase-state/nonce.rs on the tested base.
Before checkout refresh it stopped on ../../../tools/node115_lu_bintableinit_caller_6sites.py
at f7af0efa5b74dcab057d07570eaa72276c5af13e. Full-suite and registration
review remain with integration.

Final precommit replay on parent `d032b0fd2b33daa7382533c73e57dfc624779fd9` reproduced the log byte for byte. Doctor and both crate test profiles passed again. Repository verify exited 2.
verify_packets: Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs
