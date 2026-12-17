# RE-002 #3929 · ark-bn254 field callers in node #115

Linux AMD64 target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `55710c1d70090f32f07ae1040f0c28e1297a34e4`. This packet covers only
the two vendored field definitions and their native call boundary.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build facts](../RE-002-build-provenance/provenance-115.json) agree with the ELF.
Two z_vendor occurrences begin at offsets 0x443b70 and 0x447388. Neither
contains a version. The full paths begin 29 bytes earlier. Seven RELATIVE
addends identify the Fq path and one identifies Fr. All eight 24-byte
location records agree with the compiled probe including length 64, line 3
and column 10. The comparison uses the on-disk zero pointer and checks its
relocation separately. Path prefixes are deliberately remapped.

[Raw replay](offline.txt) gives 86 E8 calls from 17 distinct caller FDEs
to eight bodies. For example 0x5beb6f3 calls the sole Fr body at 0x5be9a10,
while 0x5beaf66 and 0x5beafd2 call Fq at 0x5c39e30 and 0x5beb080 calls Fq
at 0x5beef60. These distinguish conversion paths in the previously mapped
[REVM bodies](../RE-002-node115-rust-revm-bn254-references/roots.tsv).
The two Fq copies at 0x145c700 and 0x5be9540 have different callers.
The latter alone receives 32 calls from 0x5c331e0.

The verifier parses actual unwind extents and checks instruction boundaries
and entry reachability via direct branches and fallthrough, assuming calls
can return. It follows 29 jb edges to RIP-relative loads of the locations
into RDI, then calls via GOT 0x64df520 to 0x1681da0. Fr restores R14 before
the call. The probe names the helper panic_const_add_overflow. This is a
static association, without a claim that overflow occurs. Indirect callers,
tail calls, exception edges and runtime reachability remain outside scope.

All 14,426 target bytes equal the corresponding prior [ark-ec](../RE-002-node115-ark-ec-link/README.md)
and [pairing](../RE-002-node115-revm-pairing-link/README.md) linked slices
without masks. Those packets already identify location destinations. The new
evidence joins caller and branch sites with independently compiled field
constants. Each body contains four or five distinct movabs values emitted
by its corresponding assignment probe and absent from the opposite probe.
This supports Fq attribution even for the ambiguous Mul and MulAssign labels.
No new registerable bytes or gate changes.

## Pins and limits

The public ark-bn254 0.5.0 archive matches the [sv2 lock](../RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock)
checksum in verify.py. Its VCS metadata names df907e8c1601a898c2903ed7ab7bbbb10607f36b,
curves/bn254, under MIT OR Apache-2.0. Only fq.rs and fr.rs are extracted,
unchanged, into temporary scratch. The independent probe uses ark-ff and
ark-ff-macros 0.5.0 with release overflow checks. The sv2 lock attempt
lacked cached arrayvec 0.7.8, so Cargo resolved the small probe offline
and its actual lock is included. The derive emits two unexpected asm cfg
warnings. No asm feature is enabled.

The standalone fq_mul and 0x5beaa10 both span 1,274 bytes but differ at
1,189 positions starting at +0xf, well before the two unresolved PC32 and
GOTPCREL fields at +0x4f0 and +0x4f6. This is an unlinked comparison,
without ThinLTO or masks. It cannot establish a fork. The original graph,
private modifications and exact source revision remain unknown. Constants
distinguish these two probes only. A corrupted target line number fails
the location comparison independently of the whole-file digest.

## Replay

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e), Linux x86-64. Stage the pinned archive once and use a Cargo
cache populated for the packet lock. All verification is offline. No node
execution. From repository root, the following checks passed, including a
second fresh compilation with identical stdout.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-ark-bn254-proof
curl -fsSL https://static.crates.io/crates/ark-bn254/ark-bn254-0.5.0.crate -o work/ark-bn254.crate
make doctor
python3 -B "$p/verify.py" work/ark-bn254.crate >work/bn-replay 2>work/bn-build.log
cmp work/bn-replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify
git diff --cached --check
```
