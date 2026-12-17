# RE-010 #3924 · Referral address deque insertion on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only. This packet proposes one rust-alloc dependency
window for coordinator review. No registry or gate change.

## Scope and observations

src/node115-referral-code is no_std with alloc and no Cargo dependencies.
lib.rs handles status and map writes, volume.rs and volume/tree.rs sum
snapshot rows, index.rs searches the two indexes, vacant.rs constructs
104/48-byte rows and insert.rs applies physical writes. Occupied updates
and threshold conversion, branch repair and replacement have separate
paths. The selected question concerns the vacant address write only.
The seed catalogue has no inferred seeds. Neither the core nor this
insertion start was covered in the byte catalogue checked at
7b56eb22394aebca03c9651c4c6216119fa96d0e.

GNU readelf confirms the caller FDE [0x3c193d0,0x3c1a24b). Decoding
from its start finds the direct call at 0x3c19af8, followed by a bounds
check against length at +24. The entire callee [0x4548960,0x4548aa0)
decodes to 92 instructions. JA rejects index > length. The full path
calls growth via 0x64eaca0. JAE at 0x45489a0 includes the equal-halves
case in the prefix move, decrementing head with wrap. Both arms call
0x457adf0, increment length and join at the 104-byte stride multiply.
The final stores cover 104 bytes. The unwind path calls 0x4535f30.
offline.log includes full callee disassembly, object bytes and hashes.

## Comparison and limits

Following the build approach of RE-001-node115-foundation-vecdeque-insert-variants,
probe.rs instantiates Rust 1.95.0 VecDeque::insert_mut with a layout
surrogate. The driver retains method addresses for ThinLTO. Only the probe
and driver are compiled for the comparison. The rust-src prefix is remapped
to the compiler commit for panic location comparison. No target bytes are
used as build inputs. Of 320 bytes, 286 agree raw and all 284 outside
nine 4-byte object relocations agree. Each RELA field must have the
expected type, symbol family, addend and target destination. The verifier
also checks GOT addends, helper boundaries, unwind PLT, message and source
location. Four one-bit corruptions test tie direction, stride, wrap call
and growth slot, including changes within the mask.

This supports layout-equivalent alloc code. The caller does not consume
the returned pointer, so the original source API remains uncertain.
A plain optimized insert wrapper also emitted 320 bytes in exploration
but differed in register allocation and cleanup. The history types are
hypotheses. Drop glue differs (58 versus 187 bytes). Helper identities,
panic implementations, LSDA, the 48-byte reverse insert, core codegen
and whole-ELF equivalence are outside the match. No first-party byte claim.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12, commands below. The submitted commit identifies the tested tree.
- Proof of change: offline.log binds the complete compiler window to the registration call. The existing deque-registration replay independently exercises insert::register and compares both headers and buffer contents including ties, wraps and conversion exits.
- Runtime logs: offline.log and checks.log are offline only. No node execution.

Run from repository root with the pinned artifact and installed toolchain.

~~~sh
set -eo pipefail
p=research/work-items/RE-010-node115-part-action-dispatch-08-proof
r=research/work-items/RE-010-node115-referral-code-source/deque-registration
make doctor
make verify
python3 "$p/verify.py" | diff - "$p/offline.log"
cargo +1.95.0 test --jobs 2 --locked --offline --manifest-path src/node115-referral-code/Cargo.toml --quiet
python3 "$r/replay.py" | diff - "$r/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
