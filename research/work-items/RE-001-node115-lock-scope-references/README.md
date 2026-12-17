# RE-001 · Lock scope references and the detection flag

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry at `187948841a92345f85c6771c61c1c3f9aa089de7`.

Which parts of a lock scope can be linked without reading the measured
wrapper's operands? One separate 2,341-byte function predicts 4,277
operands in 57 wrappers. The [placed code](placed.bin) has 137,857 equal
bytes out of 138,191, up from 119,665. Only 0x29c15b0 now matches in
full. In 56 functions all 334 remaining differences are inside two
application calls per function. This adds 18,192 equal positions and
no new intervals. The full identity gate remains open.

## Compiler evidence

The [earlier scope experiment](../RE-001-node115-foundation-lock-scopes/)
identified 58 complete scopes among 140 large functions. Its build on the
current generic Rust source fails the recorded size check. In the
2,408-byte example at 0x29b09f0 the current build produces 2,567 bytes
and 75 fields. The two memcpy references in the stack clone paths are
absent. Removing the unrelated diagnostic adapters alone has no effect.
Adding a Copy bound to the generic row also leaves those sizes unchanged.

The [offline build](build.sh) isolates the scope code twice, using the
same driver, dependencies, compiler flags and module paths. One build
keeps the generic row. The other instantiates the row definition itself
with LockIdentity. This affects only the scratch harness. The production
crate and the original evidence remain unchanged. Both sets of twelve
sections and all concrete relocation labels are in [compiler.json](compiler.json).
Two builds with separate locked dependencies produced identical driver
object hashes and identical replay outputs. Rust 1.95.0, LLVM 22.1.2,
workspace MIT code and the original third-party licenses apply.

For each of the 58 earlier successes the concrete probe reproduces the
entire compiler section and the ordered field list. Match by section digest
and relocation geometry. Symbol hashes can differ, including the 2,341-byte
case. The twelve collector symbols in this build share identical 509-byte
bodies and ordered relocation targets. They share one role in the binding
table. The destination at 0x2343b10 spans 525 bytes. This build does not
recover its body. A [separate reconstruction](../RE-002-node115-lock-order-link/)
covers that collector.

## Static placement

The [replay](rebuild.py) checks SHA-256, file-backed .text and complete
unwind ranges. Reserve 0x29b30c0, the scope previously identified through
the 0x2502740 forwarder. Decode only its operands to create a table
keyed by ELF kind and compiler symbol, using the collector alias above.
All 77 fields must agree on 37 bindings. Reapplying those bindings must
reproduce the reserved function. The old destination records do not
participate in placement. Freeze all predictions before comparing the
other bodies.

| Field | Placed | Still open |
| --- | ---: | ---: |
| PC32 | 1,368 | 0 |
| PLT32 | 572 | 112 |
| GOTPCREL | 1,881 | 0 |
| GOTTPOFF | 456 | 0 |

PC-relative fields use destination + addend − field address. For
initial-exec TLS loads, preserve the destination register and replace
the RIP-relative load with the corresponding immediate move. The
399 held-stack accesses use −0x1180 and the 57 worker accesses use
−0x488. Each field shifted by eight fails. The [independent test](../../../tests/test_lock_scope_references_115.py)
also reverses each field and TLS opcode to the original compiler bytes.

At 0x29c15b0 both transfers use the same work probe as the reserved scope,
predicting 0x2a35070. The other application symbols lack a reference
in the reserved function. Leave both fields at compiler zero and mask only
those dwords in the relocation comparison. After placement, each pair
decodes to the same application entry, giving 56 distinct FDE starts.
A matching probe ABI does not establish payload identity or behavior.

## Negative results

The [raw comparison](comparison.json) includes twelve previously rejected
2,493-byte owned captures. They still fail. After shared placement their
only differences outside the two unresolved calls are offsets 31 and 32.
At 0x29b137c the target compares the byte at RSI + 32 with zero and skips
tracking on equality. The compiled code compares with one and skips on
inequality. The bypass agrees exactly for the two valid Rust bool values.
It differs for 2 through 255. The byte-valued flag probe changed the
function size to 2,478. Other guard and capture trials are in the
[offline log](offline.log). No branch bytes were patched. All twelve
[rejected bodies](rejected.bin) remain outside the registry.

The [archived rows](previous.json) preserve each earlier compiler source
and mask. Other candidate scopes, exact private types, application
functions, referenced data, TLS allocation and unwind-byte identity
remain unresolved. No captured code was run.

## Offline replay

Use the locked Cargo cache, Rust 1.95.0, Python 3.14 and the authenticated
node image. Use a fresh build directory on each run.

```bash
p=research/work-items/RE-001-node115-lock-scope-references
mkdir -p work/3906-base-identity
git show 187948841a92345f85c6771c61c1c3f9aa089de7:research/byte-windows.json > work/3906-base-identity/merged.json
bash "$p/build.sh" work/3906-base-identity/layout-repeat
python3 -B "$p/rebuild.py" work/3906-base-identity/layout-repeat --registry work/3906-base-identity/merged.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q --tb=short tests/test_lock_scope_references_115.py
make verify catalogue-check
```
