# RE-011 #3917 · Bridge pair encoder sizing on Linux x86-64 #115

Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds a licensed Rust probe, license, verifier, compact log and
manifest. No production source, registry or gate changes.

## Coordinator candidates

Upgrade the two existing foundation rows below for placement review.
There are zero new text extents. The counts compare fresh ET_REL code to
complete FDE ranges, first before placement and then after applying every
object relocation with no masks.

| Existing ID | Start | Raw equal | RELA fields | Placed equal |
|---|---|---:|---:|---:|
| node115-ovf-vendor-169e650 | 0x169e650 | 106/122 | 4 | 122/122 |
| node115-ovf-vendor-169e6d0 | 0x169e6d0 | 204/240 | 9 | 240/240 |

The catalogue already credits the 369-byte bridge wrapper as raw equal.
Its encode and append callees retain 80/587 and 34/370 raw differences
respectively. Their call sites supply independent placement evidence here.
The seed catalogue has no inferred candidates. The FDE index agrees with
the ranges read from .eh_frame. The earlier [bridge packet](../RE-005-node115-bridge-preimage/)
establishes the two class-zero descriptors with count one, copy and digest.
The [binding packet](../RE-002-node115-rust-ethabi-encoding-bindings/)
covers other encoder roots.

## Observed joins and placement assumptions

* The call at 0x4302d85 goes through slot 0x64e0140 to 0x169e350.
  Direct calls at 0x169e3b3 and 0x169e3c4 agree with the two destinations
  at 0x169e205 and 0x169e232 in the append function. These determine both
  code bases before comparison. The log includes instructions, hashes,
  compiler hex, applied hex and actual ELF offsets, types, symbols and addends.
* For the five PC32 entries in the compiler's tail dispatch table,
  derive each destination as section base plus addend minus entry offset.
  Exactly one aligned .rodata table satisfies all five relative differences
  at 0x47b784. Each destination and every direct internal jump lands on a
  decoded instruction. This checks local edges without claiming reachability
  for all variants from the selected bridge call.
* Four 24-byte panic records are unique by compiler bytes and RELATIVE
  filename content under the tested path remapping. Core accum.rs at
  204:1 has 27 matches. The explicit placement hypothesis chooses the
  closest record to this encoder cluster, 264 bytes away versus 10888
  for the runner-up. The held-out head body confirms the choice. This
  proximity rule is local to this build.
* The two RE-002 linked-comparison files named in verify.py supply the
  exact overflow symbol associations. Recheck both full helper hashes
  and require unique RELATIVE slots in .got. Resolve PC32, PLT32 and
  GOTPCREL (2, 4, 9) as destination plus addend minus field VA, using
  the slot VA for GOTPCREL. No operand comes from the compared bodies.
  Negative checks reject a flipped third switch entry, flipped source
  columns, the second closest accum record and a multiply-to-add slot swap.

## Rust scope and replay

[ethabi 18.0.0](https://crates.io/api/v1/crates/ethabi/18.0.0/download)
archive SHA-256 `7413c5f74cc903ea37386a8965a936cbeb334bd270862fdece542c1b2dcbc898`.
encoder.rs retains upstream src/encoder.rs lines 48–78 verbatim under
Apache-2.0 with original coordinates, removing unrelated functions and
adding an opaque referent, wrapper and test. No crate download is needed.
The test checks the two-word sum, largest safe raw and prefixed lengths
and five checked overflow paths including both dynamic array folds.
These are sizing tests. They imply no malformed request reaches those paths.

The production crate's lib.rs directly forms the 64 bytes and hashes one
padded block. Its only dependency is the local permutation adapter pointing
at node115-sponge-permutation/lib.rs. The verifier runs its unit vectors,
adversarial field tests and the adapter's included permutation suite.
The probe is separate from this dependency graph. No general token layout,
full ethabi build, unwind equivalence, upstream field identity, request
validation, signing or whole-node identity follows.

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0 on x86_64-unknown-linux-gnu.
The verifier records the specific rustc options in flags and runs
`cargo +1.95.0 test -j2 --offline --locked --target-dir work/part-bridge-02/cargo --manifest-path <manifest> --quiet`
for both manifests in the log. Only local Rust test binaries execute.

```sh
p=research/work-items/RE-011-node115-part-bridge-02-proof
make doctor >work/b2doc 2>&1
make verify >work/b2verify 2>&1
python3 "$p/verify.py" >work/b2run
cmp "$p/offline.log" work/b2run
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Before packet completion, make verify authenticated the
binary and imports then failed on a pre-existing packet digest mismatch
for src/node115-agent-erase-state/nonce.rs. That file has no local diff.
The isolated checks above cover only this contribution.
