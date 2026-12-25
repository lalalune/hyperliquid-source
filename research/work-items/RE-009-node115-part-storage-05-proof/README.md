# RE-009 #3910 storage-05 | IndexedArtifactContentSerde rejection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on 166a594cb09de4f23469b7390c0fc3d1cdbfc67e with this change.
The sole implementation unit is src/node115-indexed-artifact-variant/src/lib.rs
(no_std, core only, no Cargo dependencies). Existing target_vectors tests
use the earlier RE-009-indexed-artifact-content-codec-115 identifier TSV
and adversarial_115 checks spelling boundaries. That packet stops at the
error helper. The catalogue already registers both visitor bodies.
This change adds borrowed TryFrom rejection and Display without changing
from_name. No additional byte identity or milestone is claimed.

## Observations

offline.txt records selected instructions, FDE spans and relative relocations.
The seed calls at 0x1590729 and 0x4ee4eb9 reach 0x1500470 and 0x57c41a0.
Unsigned len minus 12 above 11 branches directly to rejection. There,
the visitor forwards the spelling pointer and length and supplies five
entries from 0x63fbf90 or 0x64b0a28 to 0x159abc0 or 0x4effa40.
Both nonzero-count paths construct two arguments and load 0x4365be.
The second formatter slot 0x64dfee0 relocates to 0x5c4f1a0. Five bypasses
the one, two and zero cases. The first write takes seven bytes at 0x9451d5.
The initial item and subsequent items share 0x44617d. The loop advances
16 bytes per entry and writes two separator bytes from 0x9451dc before
each remaining item. Both spelling adapters and the indirect item adapter
reach 0x167fa70 through 0x64df720. With width and precision flags clear,
0x167fde0 forwards pointer and length to the writer at vtable offset 24.

## Interpretation and limits

Interpret short literal runs and 0xc0 default slots as Rust formatting.
This gives verbatim spelling even for backticks, newline and embedded NUL.
The verifier checks actual pcrel FDE records, linear decode and local direct
branch destinations, then compares independently rendered ELF data to
Rust stdout. It assumes normal default formatting and successful writes.
It does not interpret the complete CFG, rediscover all valid names from
comparison instructions, execute the target, model JSON position suffixes,
allocated errors, payloads, or assert whole-function equivalence.
The separator mutation changes a recovered byte in memory after digest
verification. The second control reverses the recovered list. Both must
disagree on every rejection. The initial rustfmt check required wrapping
one assertion, corrected before replay.

## Evidence

Change types: non-ui

Test results: offline.txt and tests.txt. Run from repository root with
Rust 1.95.0, Python 3, Capstone 5.0.7 and pyelftools 0.32.

```sh
p=src/node115-indexed-artifact-variant
d=research/work-items/RE-009-node115-part-storage-05-proof
make doctor
make verify
cargo +1.95.0 test --locked --offline -j2 --manifest-path $p/Cargo.toml --target-dir work/storage05
cargo +1.95.0 clippy --locked --offline -j2 --manifest-path $p/Cargo.toml --target-dir work/storage05 --all-targets -- -D warnings
rustfmt +1.95.0 --edition 2021 --check $p/src/lib.rs $p/tests/diagnostic.rs $d/probe.rs
python3 $d/verify.py > work/storage05-replay.txt
diff -u $d/offline.txt work/storage05-replay.txt
(cd $d && sha256sum -c MANIFEST.sha256)
```
