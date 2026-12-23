# RE-004 #3908 · assets · ring key batch and extension placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Implementation and reference base `d032b0fd2b33daa7382533c73e57dfc624779fd9`.
Independent MIT Rust and static offline checks. All code addresses are ELF VAs.

## Question and changes

How does the caller combine three sites of the already matched 191-byte
descriptor, and can the extension's five unequal bytes be predicted separately?
The dependency-free src/node115-ring-span crate previously exposed only
descriptor in src/lib.rs. Export key_addresses there, implement the caller
slice in src/key_batch.rs and add tests/key_batch.rs. Existing vectors and
adversarial tests remain unchanged. This packet adds the comparison and logs.
No gate or catalogue change.

## Observations

The seed list has no inferred seeds. The verifier checks indexed .eh_frame
PC-relative start and range fields for four FDEs against the authenticated
ELF. See offline.log for hashes, selected bytes, Intel disassembly and xrefs.
Within [0x2c47660,0x2c4d2e9), start at 0x2c47d5a with the object pointer
at rsp+0x10. The earlier RE-001-node115-ring-span packet binds this owner
to an asset/pdi.rs location. Here the checked direct branches show the following.

* Two unsigned qword checks at object +0x20 and +0x40 precede calls at
  0x2c47db2 and 0x2c47e05 to 0x2d55b30 on +8 and +0x28 respectively.
  Each JA above 10000 reaches 0x2c479a3, loading r13w with 0x158.
  The first 72 bytes move from rsp+0x70 to +0xf0 directly before the
  second descriptor in memory at +0x138. The call at 0x2c47e99 passes
  +0xf0 to 0x22b2a70 with output at +0x190.
* Only then does +0x70 of the object face the same unsigned bound.
  Zero goes to 0x2c482c0. Otherwise +0x68 provides a header pointer.
  The first count is at header+0x18. RBX becomes 32*(length-1).
  The call at 0x2c4820c produces another descriptor copied to +0x250
  and passed at 0x2c4826f to 0x2317530 with the same +0x190 destination.
  The loop exits on zero remaining bytes or advances 32 bytes, checking
  old pointer+0x38 with JBE back to 0x2c48204. Oversize cases here pass
  through 0x2c48296 and reach the same low-word assignment assuming
  normal cleanup return. The indirect cleanup itself remains unresolved.
* In the extension, tag 2 takes the ring arm. It switches spans on endpoint
  equality, advances by 48 and stores the previous address at index*8.
  The other arm calls 0x238b800. The paired collector's prior Rust shape
  and two map arms are documented in RE-007-i3916-assets-l1map-key-chain.

## Placement candidate for coordinator

Upgrade existing foundation rust-alloc node115-alloc-l1map-key-extend-2317530
[0x2317530,0x2317654) from 287/292 raw to 292/292 placed, zero masks.
No additional unique extent. Use the 292-byte object excerpt and **functions**
relocation metadata in RE-001-node115-alloc-l1map-key-extend, ignoring its
target operand records. That packet built the sysroot implementation with
Rust 1.95.0. No fresh compile of that probe is claimed. The new Rust caller
is tested at value level only.

The separate 1418-byte chain peer matches outside its own relocation fields.
Decode its four BTree iterator calls and one RawVec reserve call by compiled
symbol role. Their destinations agree with independently registered 535-
and 142-byte raw-equal helper bodies, checked by digest. The placement
hypothesis is shared helpers despite differing stand-in Rust types. For
each PLT32 field compare signed little-endian S+A-P, A=-4, P=extension VA
plus object offset, against the held-out extension. Compare all intervening
bytes directly. No code is modified. offline.log preserves both complete
hex strings, symbols, predictions and observed fields. The independent
placements explain all differences at offsets 45,46,148,149,150.
Moving either helper by one byte or substituting the iterator symbol in
the reserve relocation fails. Other peer relocations remain outside scope.

## Interpretation and limits

The model treats the addresses as keys in encounter order, preserving
duplicates. It assumes valid maps and a supplied tree iterator, and exposes
the observed low word as a local rejection indicator. Original key types,
tree traversal, native allocation, cleanup, unwind identity, other caller
paths and downstream interpretation after 0x2c482c0 remain open. A next
step is to trace the consumer of the saved vector length at 0x2c482d0.
No captured execution, full caller identity or component completion claim.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0 (59807616e), Python 3.12.3,
  Capstone 5.0.7 x86-64 detail, pyelftools 0.32. Doctor and format passed.
  Nine Rust tests passed including three new tests for wrap and duplicate
  order, 10000 accepted independently with 30000 total, outer 10001,
  high-bit counts and rejection timing. Repository make verify failed on
  the pre-existing packet digest mismatch for src/node115-agent-erase-state/nonce.rs.
- Proof of change: replay below from root. Compare static output exactly.
- Runtime logs: offline.log and tests.log. Only reconstructed Rust ran.

```sh
make doctor
make verify
p=research/work-items/RE-004-node115-part-assets-13-proof
s=src/node115-ring-span
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml -- --check
cargo +1.95.0 test -q --manifest-path $s/Cargo.toml --offline --locked -j2 --target-dir work/a13build
python3 $p/verify.py >work/a13-replay.log
cmp work/a13-replay.log $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```
