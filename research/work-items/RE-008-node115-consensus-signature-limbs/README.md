# RE-008 · How does a signature read its two groups of four words?

Consensus and serialization, Linux x86-64 node #115.
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local RE-008 changes
through [the array writers](../RE-008-node115-consensus-array-fields/README.md).

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) records the builds and controls.
The [consensus tests](../../../src/node115-consensus/tests/signature_decode.rs)
check both precharges, overflow, short reads at every word position, invalid
markers on either side of the nine-byte lookahead, nonminimal integers,
little-endian ordering and the unvalidated recovery byte. The two comparison
builds each run [state comparisons](cases.rs) against the existing reader.
No target code, keys or network activity are involved.

Proof of change: [The signature prefix reader](../../../src/node115-consensus/src/signature_decode.rs)
returns the active result, remaining input and charged count. The
[previous signature comparison](../RE-008-node115-consensus-bincode-decode-and-staking-byte-matches/bincode_fork.rs)
used an error stand-in at this boundary. [The earlier scalar census](../RE-005-node115-bincode-fork-cross-cgu-identity/README.md)
excluded these two bodies. The new [implementation under comparison](limbs.rs)
reproduces both whole bodies independently of the earlier stand-in.
[Raw sections](bodies.bin) are indexed by [records.json](records.json).

Runtime logs: [validation.txt](validation.txt) includes the tested base,
artifact hash, compiler and reproducible commands. Run
`python3 -B research/work-items/RE-008-node115-consensus-signature-limbs/replay_limbs.py`
with the cached bincode 2.0.1 crate or pass its path via `--archive`.

| Signature entry | Calls at +0x13 and +0x46 | Four calls per group | Raw equal | Equal outside RELAs |
| --- | --- | --- | ---: | ---: |
| 0x2cd7830 | 0x2cd7d90 | 0x2cd7ac0 | 508/540 | 508/508 |
| 0x5821020 | 0x5821540 | 0x5821250 | 451/479 | 447/447 |

## Observable behavior

The limit mode test reads the low 32 bits at +0 and compares with one.
In limited mode the decoder checks for overflow of the count at +32,
adds 32, stores the sum and then compares it with the bound at +8. A
failed bound check preserves the increment. Overflow leaves the old count
intact. Neither case consumes a marker. Before each scalar read it refunds
eight bytes. The first refund folds into the initial check. The three
remaining refund tests reload the mode as a full word after a call. The
scalar reads charge eight bytes each. Errors retain the resulting count
and the exact suffix left by the scalar reader.

The parent repeats this for the second group and charges one more byte
before consuming the recovery value. In the parent the charging block
starts at +0x8f and the recovery store is at +0x107. The public API uses
the two canonical reader modes. Its little-endian word placement is the
inverse of [the existing certificate writer](../../../src/node115-certificate-caller/src/lib.rs).
No cryptographic admission decision follows from a successful decode.

The production library uses the existing [reader state](../../../src/node115-u64-reader-state/lib.rs)
directly. Cargo resolved that path dependency in consensus, action-dispatch,
exchange and hl-node. The compiled comparison below is scoped to the two
private limb functions. No byte claim is made for the public wrapper.

## Compiled comparison and data

[replay_limbs.py](replay_limbs.py) reads the digest-pinned RE-005 Rust
comparison declarations. The first build uses a safe local fixed collector.
The second links the unchanged MIT-licensed bincode 2.0.1 impl_core.rs from
the authenticated archive (Ty Overby, 2014). The different collector and
error-flow choices are sufficient to reproduce the two observed schedules.
The initial uniform refund condition differed at three instruction bytes
in each build. The comparison explicitly distinguishes the first refund
from the later reloads. This does not identify the original Rust spelling.

All 16 mask fields are four-byte object RELAs with addend -4. The eight
PLT32 calls go to the two scalar decoders. The local PIE scalar has length
228 and is retained as a negative in each row. A separate PIC compilation
recreates the complete 229-byte registered scalar source. Both are kept
distinct from the 540-byte and 479-byte PIE callers. The other eight
operands are four PC32 source locations and four GOTPCREL panic slots.
Slots 0x64df830 and 0x64df848 reach 0x1680c10 and 0x1681e40. Applying
the target layout reproduces 1,019 of 1,019 text bytes. The verifier also
checks each incoming instruction, registry source, changed opcode,
changed displacement and shifted path pointer.

The unwrap Locations at 0x644f218 and 0x64b0f08 reference 0x437b43,
`z_forks/bincode-fork/src/de/impls.rs`, line 499 column 20.
The refund Locations at 0x644f3a0 and 0x64b0ff0 reference 0x434850,
`z_forks/bincode-fork/src/de/decoder.rs`, line 93 column 13. The target
records agree with independently packed fields and the two positions in
the published source. The local records name limbs.rs and have different
coordinates. Both raw records are saved. These four data records remain
unequal in the compiled objects.

These standalone fork bodies belong to serialization under the earlier
RE-005 classification. The two caller and two scalar intervals retain
their prior owners. The frozen direct sample now has 272 of 300 functions
and 100,976 of 121,063 bytes matched. The remaining 28 addresses are listed
in the report. No full-module gate or whole-ELF equivalence is claimed.
