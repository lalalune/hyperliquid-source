# RE-011 #3918 · #115 EVM transient address creation shares one TLS cell

Worker nested-evm-021, component evm. Linux x86-64 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9651225dfb6366c13db798484589427be20bbe44. Packet-only static analysis.

## Evidence

The earlier [TLS comparison](../RE-011-node115-transient-rollback-branches/tls-seed-i3918/README.md)
left TLS layout open. [TSTORE](../RE-011-transient-storage-115/README.md)
and [journal evidence](../RE-011-node115-transient-journal/README.md)
identify the independent forward writer. This check uses that writer to
place both TLS fields of the rollback dependency and follows both results
into the inner slot hash.

* TSTORE call 0x2994f0c enters 0x2972390. Follow nonzero input, no
  candidate, an empty control, available growth and initialized global
  storage. Direct FS operands at 0x29725f7 and 0x297260b give -0x578.
  With AMD64 variant II TLS and the aligned PT_TLS extent 0x1180,
  that is module offset 0xc08, or .tbss+0xe8. The eight bytes start in
  zero-fill, beyond the 0xb20 file image. This describes initial storage
  only. The writer uses RSP+32 in the first multiply.
* Tag 10 at table 0x942248 reaches 0x5be372b. Follow present context,
  nonzero saved word and vacant address after 0x5be37c8 calls 0x5be1e70.
  Here FS:[0] supplies the thread pointer, and RBX holds the stack address.
  Both paths store the folded first product in TLS and use the folded
  second product for the new map. Thus on the same thread these operations
  can advance one another's state. Equal output seeds are not implied.
* Distinct empty headers 0x6441bc8 and 0x64bf8c8 each have one RELATIVE
  relocation to the same sixteen FF bytes at 0x450150. With first-group
  insertion, both paths subtract 64 times the index from the control base.
  The writer stores at bucket end minus eight (0x29726fa) and consumes
  that word at 0x297270d. Rollback stores at 0x5be3907, passes end minus
  40 at 0x5be3a18 to 0x5be1fd0, which reads +32 at 0x5be1fee.
  The shared field's interpretation as the per-map seed follows from
  these uses and the dependency comparison.

## Comparison and limits

The physical child is a no_std reconstruction adapter. Its lib.rs
rollback_transient_record calls address_entry and or_default on this
branch. The locked hashbrown 0.17.2 map uses foldhash 0.2.0 with std.
The verifier builds this library twice and checks the wrapper's GOTPCREL
+0xad against the actual archive function and its single 8-byte TLS symbol.
No test or build probe is attributed to the production node.

For the 67-byte helper, model TLSLD plus __tls_get_addr relaxation to
the 12-byte AMD64 thread-pointer load, then place DTPOFF32 +29 and +45
from the writer. Compare helper offsets [1,33) and [39,62) against
0x5be3809 and 0x5be382c. Both builds agree on all 55 selected bytes,
without masks. The prologue, distinct stack setup/multiply, delayed
final fold and epilogue are outside this comparison. Shifting the cell
eight bytes either way or flipping either memory operand's ModRM bit
separately fails. This is a cross-site placement check, not recovery
of the complete linker layout or a unique native symbol name.

offline.log records ELF VAs, raw bytes and four body hashes. FDE initial
PCs use signed PC-relative fields at FDE+8, followed by ranges. The
verifier decodes each complete span and walks selected paths with normal
call returns. It assumes the standard Linux FS base convention. No captured
execution, runtime state, full CFG, unwinding or whole-function identity.
No new registerable window, duplicate membership or gate. Next compare
the writer's growth continuation with the physical reserve implementation.

## Reproduce

From repository root on Boat with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32, GNU ar 2.42 and Rust 1.95.0. tests.log contains the
test lines only. Vendored foldhash warns about a function cast at seed.rs
line 152. Integration retains the full suite.

```sh
p=research/work-items/RE-011-node115-nested-evm-021-proof
d=src/node115-transient-rollback-branches
make doctor
make verify
python3 "$p/verify.py" >work/021replay
cmp work/021replay "$p/offline.log"
cargo +1.95.0 test -j2 --offline --locked --release --target-dir work/021build --manifest-path "$d/physical/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
