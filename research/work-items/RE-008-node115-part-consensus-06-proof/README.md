# RE-008 #3926 consensus worker 06 — state caller to indirect insertion

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and tested parent `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`.
What records reach the leaf and can this caller hit its entry trap?

## Observations

The existing catalogue credits all 246 bytes of 0x26d4280. The prior
RE-001-node115-indirect-triplet-insertion packet left construction and
positive length open. offline.log gives ELF virtual addresses, four actual
.eh_frame records decoded via their PC-relative initial locations and ranges,
body hashes and selected instruction bytes. verify.py checks linear decode
and local direct jump boundaries in those ranges. It does not traverse all
possible indirect entries.

* At 0x2e0f4d3 the loads from +0x298 and +0x280 feed RBX and RCX.
  Exclude RCX == 1<<63. For nonzero RBX, 0x2e0f521 loads +0x290.
  CMOVAE and SUB subtract RCX once if needed. JA after the subtraction
  at 0x2e0f53d selects a second span only for strictly positive excess
  over the remaining tail. Equality uses a single span. Zero clears
  both bounds and excess. Three IMULs scale by 120 from base +0x288.
* The tag 2 descriptor at rsp+0x4b0 carries two start/end pairs.
  CALL 0x2e0f5f8 passes this and rsp+0x460 to 0x2346b80.
  The producer exchanges exhausted spans, advances by 120 and pairs
  each address with itself plus 32 (0x2346bcf and 0x2346d5c).
  The first pair stores at 0x2346ca3/6, subsequent pairs at
  0x2346d00/5 with 16-byte steps. The count starts at one, advances
  at 0x2346d0a and returns at output+16. Both spans empty give count zero.
* RDI/RSI reload from rsp+0x468/470. Unsigned JAE at 0x2e0f61e
  supplies the lower bound to 0x2e1066e, whose JAE diverts lengths
  >=21. Only 2..20 reach CALL 0x2e10682 with EDX=1, satisfying
  the leaf guard. Both normal call exits join the bypass at 0x2e0f624.
  The alternate slot 0x64e8778 has RELATIVE addend 0x4f440e0.

## Inference and scope

Model +0x280/288/290/298 as capacity/base/head/count for this path.
Assume count <= capacity, head below twice capacity for nonempty input,
valid non-null storage and successful allocation. ring.rs independently
represents payload by base-relative offset and key identity by traversal
ordinal. It snapshots immutable words at +32/+36/+40 for small sorts.
The existing no_std lib.rs implements stable insertion. Its safe guard and
coordinate assertions remain unchanged. Its std input_only_driver.rs
parses already projected pairs. Existing adversarial and sealed tests
cover the leaf. No third-party Rust dependencies. The new sibling module
is compiled by tests/ring.rs and probe.rs and is not re-exported by the
hash-pinned library.

Large reports dispatch only, leaving adapter output untouched. The target
has already collected records there. Excluded are sentinel representation,
allocation behavior, faults, source type names, whole caller reachability
and consensus policy. Next trace the alternate callee's ordering. No new
byte registration, compiler identity or gate claim.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7
x86-64 Intel detail, rustc 1.95.0. From repo root run

```sh
p=research/work-items/RE-008-node115-part-consensus-06-proof
s=src/node115-indirect-triplet-insert
mkdir -p work/c06
make doctor
make verify
cargo +1.95.0 test --offline --locked -j 2 --manifest-path "$s/Cargo.toml" --target-dir work/c06/target
cargo +1.95.0 test --offline --locked --release -j 2 --manifest-path "$s/Cargo.toml" --target-dir work/c06/target
python3 "$p/verify.py" >work/c06/replay
cmp work/c06/replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 7 integration tests pass per profile, including two new
caller tests. The probe links the real optimized Rust library. Its 9,523
cases compare with a manual static lift using decoded strides, offsets,
bounds and Python stable signed/unsigned tuple ordering. No target execution
or instruction emulation. Mutating the upper immediate to 20 and both key
displacements to 28 in memory separately yields 188 and 7,786 disagreements.

Runtime logs: offline.log and tests.log. An initial release command timed
out and passed on retry. Editing lib.rs initially broke an older manifest,
resolved by restoring it and isolating the module. Boat's attempted upstream
sync failed on the unrelated owners.tsv.gz LFS object. Validation uses the
parent above and excludes unrelated untracked sync residue.
