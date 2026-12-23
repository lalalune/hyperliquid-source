# RE-009 #3923 · ABCI quorum line escape and capacity proof

Linux x86-64 node #115, ELF virtual addresses in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout `98827506961288d8db81c904c03a5038cb9adc07`.

Does the compact row's 66-byte hex string reach the output intact through
the JSON escape helper, and can the complete line force buffer growth?
[RE-008](../RE-008-abci-digest-quorum-log-115/README.md) established the
writer and shape. [RE-017](../RE-017-next-height-digest-witness-115/README.md)
checked the decimal height. This packet binds the three specific string
arguments to the relocated classification table and the sufficient-space
copy branch. The checked-in child is a logical formatter over the parent's
ReferenceRow. Only probe.rs is a new offline adapter.

## Observations

- Layout A at 0x5a05c36..0x5a05c5e stages row +0x48 and +0x58 as two
  digest lanes and +0 as the qword at record +0x20. Writer 0x4e3a020
  saves RDX in R12 and passes it back as RDX at 0x4e3a159. On this path
  0x50e6fe0 starts the vector at length zero and capacity 128.
- 0x537d7db initializes bytes 0,1. The first key writer skips the comma
  at 0x5077232 and stores 2 into byte 1. The second falls through
  0x5073b42 to emit a comma. Calls 0x5077279 and 0x5073b89 pass
  `height` and `d` to 0x50a3510. The third call at 0x4e1c28b uses
  RSI from RAX and the returned RDX length from the hex helper.
- Slot 0x64e4d08 resolves by RELATIVE relocation to 0x2eabb50. The
  caller clears R8D, disabling first-nibble suppression. Prefix word
  0x7830 and alphabet at 0x455d40 give lowercase prefixed hex. With
  RCX=32 the first two bytes occupy positions 2..5. At 0x2eabc20
  R8 starts at 7 and R11 at 2. Thirty iterations store at R8-1 and R8,
  advancing R8 by two. The decrement at 0x2eabc5c yields 66 in the
  returned slice length via R9.
- Slot 0x64e13d8 resolves to 0x946dcc. All 21 distinct bytes across
  both names, prefix and alphabet index zero. At 0x50a3540 after k
  zero entries, RBX + R15 is length + 1 - k modulo 2^64. Equality
  with 1 exits at k = length. RBP advances while RSI stays unchanged.
  The tail at 0x50a36d2 checks length against remaining capacity,
  calls the memcpy import at 0x50a36f3 with original source and RBX
  length, then adds RBX to the vector length.

## Inference and limits

Assuming normal allocation, ordinary memcpy semantics and the earlier
unsigned decimal result, all three slices append unchanged. Punctuation,
keys, digest and LF total 85 fixed bytes. Adding 1..20 digits yields
86..105 bytes. Because each step only appends, every prefix fits with
at least 23 bytes spare. This includes LF before 0x50e70f0. The selected
path excludes allocation failure, hidden mutation and runtime rebinding.
No persistence, quorum decision, checkpoint correctness or node execution
is established. A next check would follow short writes inside 0x14c37f0.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64 commands below. Two existing child tests passed.
  [Offline output](offline.log) records tool versions, nine decoded
  .eh_frame ranges, unmasked SHA-256 values and call bytes. Capstone
  x86-64 detail mode checks in-range direct jump destinations against
  instruction boundaries and selected branch conditions. This is a
  bounded static check, without a whole-program reachability claim.
- Proof of change: 256 child outputs match 24,317 bytes derived from
  ELF punctuation, names, prefix and digit alphabet with decimal heights
  supplied by Python. Heights include zero, u64 maximum and neighbors
  of powers of ten through 10^19. Every lane spans all 256 values.
  Replacing each of x, h and f independently with the quote classification
  in copies of the real table fails the domain check after authentication.
- Runtime logs: [offline.log](offline.log) records the independent Rust
  probe and static verifier. No captured program ran.

From the repository root with work/ present, run

```sh
make doctor
make verify
cargo +1.95.0 test -j2 --locked --offline --manifest-path src/node115-digest-reference-handoff/quorum-line/Cargo.toml --target-dir work/020target
p=research/work-items/RE-009-node115-nested-abci-020-proof
bash "$p/replay.sh" >work/020replay
diff -u "$p/offline.log" work/020replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay script records exact rustc flags. No new implementation
membership or gate credit is requested.
