# RE-005 #3907 · GreetingHash and the ABCI stream decoder on #115

Serialization, Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline rebuild recorded on 9651225dfb6366c13db798484589427be20bbe44 with this packet.
All edits confined to this directory.

## Evidence

Change types: non-ui

Test results: From the repository root with work/index/node-115-fde.tsv and
the locked Cargo inputs cached, run the following command.

    bash research/work-items/RE-005-node115-resolve-serialization-2ce1dc0-proof/build.sh

Both Rust tests passed. All 6,373 proper prefixes failed, all three complete
greetings retained their suffix, and four malformed or over-budget cases
produced the expected errors. The verifier rejected changes to the opcode
and first relative call field in each lower candidate. It reproduces the
entire JSON before checking the manifest. Initial make doctor and make verify
passed (analysis ready, exact rebuild still open, 39 imported files and
9,988 manifests verified). Integration suite deferred to coordinator.

Proof of change: The prior wave 5 parent supplied a stand-in for GreetingHash.
The linked source here reaches all three nested branches, including cleanup.
The following complete FDEs are candidates for coordinator review.

| VA | bytes | raw equal | equal outside RELA | fields | role |
|---|---:|---:|---:|---:|---|
| 0x2ce1dc0 | 3186 | 3089 | 3086 | 25 | assigned GreetingHash |
| 0x2e3c0f0 | 482 | 474 | 474 | 2 | signature callback |
| 0x542efe0 | 482 | 476 | 474 | 2 | second instance of that callback |

Only the first row belongs to the assigned denominator. The callback rows
share one compiler body. The five other comparisons in result.json are
existing windows, including the 920-byte parent, with no new credit requested.

Runtime logs: [offline.log](offline.log) records the offline Rust tests and
static checks. [result.json](result.json) contains the unplaced compiler hex,
SHA-256 pairs, symbols, FDE addresses, CFI, exception tables, calls and
relocations as [section offset, ELF kind, signed addend, symbol, destination VA].
For unnamed section symbols the exact section name is used. No captured code ran.

## Observations

The three sites 0x26fea2f, 0x26feb56 and 0x26fef03 call 0x2ceaf00. Its
six PC-relative table entries at 0x60c07c agree with the object. Arm zero
reads the blob and integer and calls 0x2ce1dc0 at 0x2ceaf98. The latter
is 603 instructions ending at 0x2ce2a32, FDE 0x11987e4, LSDA 0x278170.
It reads a u32 at 0x2cd79c0, checks success byte 18 and dispatches 0, 1, 2.
The error references GreetingHash at 0x60f7b7 and inclusive range 0..2 at
0x456bb0. The output error niche is 0x8000000000000004.

* Zero charges and reads 32 bytes, then loads 0x2e3c0f0 into rdx twice
  for 0x232cfe0. That helper saves rdx in r14, caps initial capacity at
  floor(1048576/72), refunds 72 before call r14 at 0x232d136 and reads
  lengths through 0x2cd7ac0. Both callback calls go to 0x2cd7d90, which
  calls the u64 reader four times. The final digest goes through 0x2941350
  to 0x2cd7ca0. The failure path drops both vectors via 0x2c9cbb0.
* One calls 0x27392f0 then reads another 32 bytes inline. The two row
  callbacks 0x24e80f0 and 0x2455370 call 0x2cd7d20 then 0x2cd7830, reaching
  the same four-word reader twice. Both normalization paths reach 0x2318520.
* Two calls 0x2cd9710 three times. Each reads two usize values via 0x2cd7bb0
  before the 2048-byte read. The success allocation is 0x1830 bytes.
  The 128-byte GreetingHash fits inline in the 160-byte outer enum.

The u32, u64 and usize slow paths resolve via slots 0x64e7f70, 0x64e6c38,
0x64e7f80 to 0x5822490, 0x58225c0, 0x5822710 respectively. The verifier
checks seven prior placed fork comparisons separately from this build.
After a count and bad first limb, 4 + 32 + 8 + 32 = 76 bytes remain charged.
The earlier vector reservation reaches 116 and fails at a limit of 115.

## Build and limits

The MIT reconstruction combines the wave 5 decoder traits and outer caller,
newtype-u8x32 scalar varints adapted by codec.py, the inline-usize-pair
record source and the whole-serialization lock. Rust 1.95.0, edition 2021,
opt-level 3, overflow checks, v0 mangling, ThinLTO, 4 library and 16
application codegen units, tikv-jemallocator 0.6.0, offline Cargo -j2.
The test executable is separate from the saved optimized objects.
Names other than the diagnostic strings, generic types and original source
organization are inferences. Early trials gave 1,817 bytes for direct array
construction and 3,154 with Box::new(array::read(d)?). Binding the decoded
array before boxing yielded 3,186. A direct signature wrapper gave 473
bytes. Reconstructing the three fields after decoding gave 482.

The verifier checks actual .eh_frame PC, range and CIE reference, compares
CFI and LSDA contents, and checks decoded local branch boundaries. Only the
four-byte compiler relocation fields are excluded from the nonrelocation
count. PC32 (2), PLT32 (4) and GOTPCREL (9) are checked by reversing S+A-P
on the target against the listed destinations. No bytes are patched.
An equal-size FDE search ignoring just these fields found one hash and two
callbacks. The upper instance has disjoint callers 0x5820e50 and 0x58253f0
and calls 0x5821540 twice. Selecting it for the lower vector would break
both the caller and the four-word reader edges.

Some bindings use observed target VAs. This does not derive a complete linker
layout. CIE/personality equivalence, map normalization and destructor bodies,
allocator internals and full transitive code identity remain open. The map
model follows the earlier L1Map hypothesis. Scalar, vector and limb evidence
from prior packets does not imply identical codegen for those helpers in
this build. No gate, registry, production transport or full-node claim.
