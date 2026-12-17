# RE-007 #3916 | risk | Per-user spot map replacement

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in `src/node115-risk-spot-keyed-refresh/per-user.patch`.
Tested base 0950eb3690130d187e3066a11819e5fa925b8080 plus this change.

The earlier packet pins main.rs by SHA-256. Direct editing failed make verify.
To preserve that packet, verify.py checks the base digest and applies the
Rust patch with zero fuzz to a temporary crate under work/. It uses the real
locked manifest, existing integration test and vendored dependencies. The
default checkout build remains unchanged. The verifier extracts objects
before cargo test because the test build adds separate recon objects.

## Observations and coordinator candidates

* The existing 350-byte caller calls 0x3ceb880 at 0x3bfa13e and the
  callback at 0x3bfa23f. Its normalized match survives this change.
* Candidate 0x3ddbb40..0x3ddbc7e, 318 bytes. The callback halves the requested
  length, falls back for zero half or zero split budget, and checks subtraction
  against the available slice before scaling by 112. Underflow branches to
  0x3ddbc65 (the target contains `mid > len` and a Rayon slice location).
  The sequential path skips zero length, adds 32 to the bucket pointer,
  loads a 32-bit argument and calls 0x3674a40 at 0x3ddbc46 with stride 112.
* Candidate 0x3674a40..0x3674b3a, 250 bytes. At 0x3674a60 the helper passes
  stack output, old map pointer and spilled argument address to **0x3cebeb0**.
  The old first word selects the signed-minimum tree path (drain via
  0x390e190), zero capacity, or a free through 0x64df4a0 with capacity times
  24. Two 16-byte stores replace the map on return and on the cleanup path
  before 0x63f0a50.
* Two new normalized-only matches, zero raw matches, zero unmatched in the
  selected build. 568 bytes with 44 relocation bytes and 42 raw differences.
  The existing caller adds no new coverage. No registry or gate change.

## Inferences and limits

The inferred 80-byte value has a map at +32 in this IndexMap layout. Only
the bucket-relative offset is established. The prefix and suffix are opaque.
The two builders are separate empty stand-ins. Their actual transforms,
key meaning, entry types, balance units and any economic effects remain open.
The consuming fold and extra drops provide codegen context only. No helper
identity outside these comparisons, runtime, LSDA or whole-node claim.

The original callback object had a five-byte NOP at +0xfb where the target
adds 32 then pads. After introducing the map replacement, default codegen
produced a 398-byte callback. Trials with 8, 16 and 32 units produced a
370-byte outer caller. Four units for recon alone reproduce all three.
This is a build choice, not evidence of the original compiler flags.
Dependencies remain locked IndexMap 2.7.1, Rayon 1.10.0, rayon-core 1.12.1
and tikv-jemallocator 0.6.0 with the existing vendored patches.

## Evidence

Change types: non-ui

Test results: Run from repository root on Linux AMD64 with Python 3.10+,
pyelftools, Capstone and Rust 1.95.0. The supplied Rust test covers zero,
one, two and seventeen users with both map representations, a maximal key
and adjacent canaries. The existing integration test checks repeatability.
Empty output tests only the stand-in. Only reconstructed Rust runs.

```sh
make doctor
make verify
P=research/work-items/RE-007-node115-part-risk-29-proof
python3 $P/verify.py >work/r29-replay.txt
diff -u $P/offline.txt work/r29-replay.txt
(cd $P && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier decodes signed PC-relative FDE starts and
ranges at indexed .eh_frame addresses, checks instruction coverage and
internal jump destinations, then compares fresh ThinLTO objects. It excludes
only four-byte RELA operands with addend -4 (PLT32 4, GOTPCREL 9, PC32 2).
It checks symbol fragments and target effective addresses including GOT
slots. Anonymous data contents and GOT pointees are outside the identity
claim. Changing the real object offset immediate from 32 to 24 must leave
a difference at +0xfe.

Runtime logs: [Static comparison](offline.txt) including both Rust tests.
