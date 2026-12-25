# RE-004 #3913 · Compact volume input to subaccount admission

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a`. Worker new23-child-fees-026.
Non-UI static evidence only. The change adds this explanation, verify.py,
offline.log and the relative packet manifest.

## Question and prior evidence

Which key supplies the volume used by the compact create handler, and does
copying a nonempty label change the value reaching admission?
RE-004-node115-whole-fees-proof already lists the E8 at 0x5342fc3.
RE-004-i3913-b-segments checks three other incoming calls and provides the
registered node115-fee-segments Rust sum object. RE-010-node115-timed-router-second-instance
identifies the handler pair. RE-010-i3925-vaults-create-row covers the
consumer. This replay joins the two registered bodies across the uncovered
caller, including the label-dependent spill and the admission lookup arguments.

At the tested base byte-coverage.json assigns 0x5ab7f60 to fees and 0x366a620
to vaults (1649/1649 raw). Neither handler overlaps a registered window.
The seed catalogue is empty. The verifier parses actual .eh_frame records
and decodes the caller from its FDE start. Only the selected incoming E8
is traced here. The other scan hits are candidates.

## Observations

* On precheck result 0x1a2 and zero state+0x978 count, the target reaches
  0x5342f46. The 20 bytes supplied by entry RDX survive in memory addressed
  through RBP. The precheck's separate 20-byte output is distinct in the
  provenance model. The original bytes supply both lookup 0x4716880 on
  entry RCX+0x3c58 and the leading key at descriptor+49. The lookup return
  occupies +8, the qword tag and leading byte are both 1, and +16/+32 are
  null pointers. No end-pointer initialization is assumed.
* 0x5342fc3 calls the compact sum with seed zero and entry RCX as maps.
  RAX goes to R8. Zero length at entry RSI+16 skips the copy. Nonzero
  length and successful allocation save and restore all eight bytes via
  RSP+0x138 across two calls. Both paths reach 0x5343162 with the same
  tracker, original key bytes and unscaled sum in RSI, *RDX and R8.
* The RIP slot 0x64e6a48 resolves by R_X86_64_RELATIVE to 0x366a620.
  The unsigned comparison admits equality at 10,000,000 to the next
  lookup, which receives the same tracker and key. This does not imply
  creation succeeds. The larger peer calls the same lookup and admission
  but selects 0x5ab80d0. Its fold cannot substitute for this package.
* The compact object has 347/363 raw equal bytes. All 16 differences are
  four PLT32 fields with addend -4. The prior validator binds three to
  node115-fees accumulate_compact and one to the child's batch using
  decoded target destinations. No patching, fresh compilation or claim
  about allocator identity. tikv-jemallocator is the probe main's allocator.

Master, candidate child, label and admission are inferred names from the
above packets. The verifier tracks byte origins on two selected normal CFG
paths, discards volatile registers across calls and assumes ordinary SysV
preservation, disjoint inputs and expected call effects. It summarizes
precheck success, lookup, fold, allocation success and copy. It does not
execute node code, prove reachability from a transaction, model nonzero
collision tables or unwind paths, or establish helper equivalence.
Coordinator candidate for a future reconstruction is 0x5342e30..0x53436f6
(2246 bytes). No new matched window, byte credit or gate is requested.

## Offline checks from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32. The log includes FDE hashes,
raw instruction bytes, call fields, path successors and four independent
single-bit corruptions of caller bytes. Each must fail for its named reason
after the image digest check. The main checkout passed `make doctor`.
`make verify` exited 2 at verify_packets.py with a digest mismatch for
src/node115-agent-erase-state/nonce.rs before packet creation. No shared
files were changed. No full-suite claim.

```sh
set -eo pipefail
p=research/work-items/RE-004-node115-new23-child-fees-026-proof
python3 -B research/work-items/RE-004-i3913-b-segments/verify.py
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
