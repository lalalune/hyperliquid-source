# RE-010 #3924 · GovVote caller placement on node #115

Worker part-action-dispatch-06, Linux x86-64, base
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Registerable replacement for `node115-fp-action-dispatch-gov-vote-2c19100`
in fp-action-dispatch, FDE [0x2c19100, 0x2c1960a). Use linked.hex decoded
from offset zero, length 1290, no remaining relocations, body SHA-256
`bab41513a4af8dec464cfe66bf728849de8fcf552b7768a8710fcc0af46f7e71`.
Wave 1 had 1282 equal bytes. Its only differences were offsets 1118–1121
and 1241–1244. All 1290 now agree. No new interval, gate or registry edits.

## Scope and evidence

The assigned standalone no_std lib.rs uses alloc BTreeMap and Vec with no
third-party dependencies. It models keyed vote state, including ordered
rejections, checked sums, cursors and the boost cutoff. tests/contract.rs
includes 8000 synthetic cases from tests/reference.py. Physical storage,
admission and result wrapping remain outside its model. The existing
[core comparison](../RE-008-node115-staking-identity-batch-18/) already
covers the selected body at 0x3c33f10 except 22 four-byte relocations.
This packet resolves its caller. It makes no source changes.

* Recompile the [wrapper](../RE-010-node115-governance-vote-wrapper/)
  and four disjoint siblings in one Rust object. objects.json gives compiler
  hex and actual ELF RELA tuples (offset, x86-64 type, addend, symbol).
  Only the numeric ThinLTO suffix is abbreviated for display and storage.
  Matching uses full symbol identities including section symbols.
  rebuilt.hex retains the unplaced GovVote section.
* Read the unwind header, CIE encoding and actual FDE ranges. Identify each
  sibling uniquely among disjoint registered dispatch shard rows of equal
  extent, ignoring only its own object relocation fields. For each shared
  symbol require the same binding from all four sibling xrefs, including
  agreement at repeated sites. This predicts 13 fields. The shared PC32
  location at +1241 resolves to 0x6493b30. Its relative pointer identifies
  indexmap/src/map.rs at line 762 column 26. The compiler emits line 697
  column 26 with pinned indexmap 2.5.0. The descriptor itself differs.
  The placement inference relies on shared symbol use across handlers.
* Associate boundary::vote with staking vote by the existing wrapper and
  core contracts (state, voter, proposal, choice, time and result).
  Check the registered Rust core's unique 102-byte prefix in .text and
  all 2374 non-field bytes of the 2462-byte FDE. Exactly one .got
  R_X86_64_RELATIVE addend points there. This predicts GOTPCREL +1118
  via 0x64e5bc0. The stub supplies the ABI only. The logical crate is
  tested separately and is not the source of the native wrapper bytes.
* Emit immutable compiler spans interleaved with signed 32-bit S+A-P
  values using the slot for GOTPCREL and the stub address for PLT calls.
  No measured caller operand supplies a binding. Compare all bytes, decode
  the complete wrapper and check local branch boundaries. comparison.log
  shows the call at 0x2c1955c and compare against Accepted (0x1a2).
  Success sets 0x0e and failure sets 0x0f before the common store.
  Reject a changed GOT addend, inconsistent reserve location and one
  low-bit corruption per target byte after digest verification.

Only the packet is new. No captured code was run. Helper implementations,
unwind identity, original source, compiler settings and runtime equivalence
are outside this result. No full suite or hosted checks are claimed.

## Replay from repository root

make doctor and make verify passed on the base. The first offline harness
build lacked hashbrown 0.14.5. A locked fetch of the harness manifest
retrieved it and indexmap 2.5.0. With pinned crates cached, the following
uses rustc 1.95.0, pyelftools 0.32 and Capstone 5.0.7. The initial export
used --emit after the build directory. Normal replay checks stored files.

```sh
set -e
p=research/work-items/RE-010-node115-part-action-dispatch-06-proof
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR=$PWD/work/p06/build cargo +1.95.0 rustc --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
python3 -B "$p/verify.py" work/p06/build >work/p06/recheck
cmp "$p/comparison.log" work/p06/recheck
export CARGO_TARGET_DIR=$PWD/work/p06/tests
m=src/node115-governance-vote-state/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m" -- --test-threads=1
cargo +1.95.0 test --offline --locked --release --manifest-path "$m" -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

tests.log retains the named test results by profile without paths or timings.
