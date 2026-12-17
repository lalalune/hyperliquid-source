# RE-005 #3907 · Checked read32 caller byte provenance

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision 2bb8bdba6d1246990e07a61d0723317890ad881e. Independent Rust in
`src/node115-checked-read32-projection/lib.rs`, the sole no_std unit.
Cargo.toml and Cargo.lock declare no external dependencies. The old read32
required a full array even to describe a short read. The new wrapped_read32
uses the same accounting with a deferred array load and accepts empty slices.

## Static observations

The seed catalogue has no inferred addresses. Both FDEs already have catalogue
credit (cross-CGU primitive and newtype wrapper). The earlier RE-001
checked-read32 and checked-read32-caller-result packets leave the provenance
of the copied error bytes open. This check composes their stores and loads.
No new byte window is proposed.

The verifier reads the zR CIE and two pcrel sdata4 FDEs from .eh_frame,
maps VAs through .text and checks all local CFG successors, treating the
direct call as returning. See offline.txt for the 68 decoded instructions.
At 0x4e182ed the wrapper calls 0x5821430 with RDI = RSP+40 and RSI unchanged.
The tag test at 0x4e182f2 selects two 16-byte loads from RSP+48/+64 on
error or +41/+57 on success. The temporaries begin at +7 or +0 respectively.
The common tail at 0x4e18338 reloads them and writes at RBX+RDX with
RDX = 8 or 1, then writes the tag at RBX. The leaf's unsigned JA at
0x5821440 skips the counter store on overflow. JBE at 0x5821451 follows
the store, so over-limit and short input both retain a nonoverflowing charge.

## Derived effects and limits

Offsets are half-open in the outer 40 bytes. The tag is always defined.

| Route | Other defined bytes | Copied without leaf definition | Untouched |
| --- | --- | --- | --- |
| success | [1,33) | none | [33,40) |
| short | 8 and [16,24) | [9,16) and [24,40) | [1,8) |
| limit or overflow | 8 | [9,40) | [1,8) |

UnspecifiedCopy means no reaching leaf store defines the source. No concrete
stack value, protocol field, or observable serialization of padding is inferred.
The Rust API reports effects with an input-relative offset and assumes valid
disjoint storage. It does not reproduce the native ABI. The verifier uses
a hand-reviewed branch model with decoded thresholds and static SIMD byte
origins. It checks finite fixtures, without executing or emulating the target.
No compiler identity, relocation normalization, ownership expansion or gate
change is claimed.

## Offline replay from the repository root

Use Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0. The probe links the real
lib.rs as an optimized rlib and prints cursor, remaining, count and 40 byte
effects. In offline.txt, -- means untouched and ?? means unspecified copy.
Lengths 0 through 65 cross four modes (including 257) and four count/limit
pairs. The negative control mutates the decoded input window in memory at
0x4e18302 from 0x30 to 0x2f after authentication and repeats CFG and origin
checks. The displacement must fail the origin check independently of hashing.

```sh
make doctor
make verify
p=research/work-items/RE-005-node115-part-serialization-10-proof
mkdir -p work
python3 "$p/verify.py" >work/serialization10.log
diff -u "$p/offline.txt" work/serialization10.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cd src/node115-checked-read32-projection
export CARGO_BUILD_JOBS=2
cargo +1.95.0 fmt --check
cargo +1.95.0 test --offline --locked
cargo +1.95.0 test --offline --locked --release
cargo +1.95.0 clippy --offline --locked --all-targets -- -D warnings
```
