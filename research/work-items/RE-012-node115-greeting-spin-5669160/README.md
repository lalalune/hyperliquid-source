# RE-012 #3927 | How is a cross-worker snapshot result published?

Node-runtime research allocation. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c950e84a5c plus the lane's [pool](../RE-012-node115-greeting-pool-59ea8a0/)
and [worker](../RE-012-node115-greeting-worker-59ebeb0/) probes. Static only.
All addresses are linked ELF VAs with exclusive ends.

## Evidence

At 0x59ea8ff the cross-registry branch loads rsi with 0x5669160 for
submission to 0x5bbfe20. The callback has a unique overlapping FDE
0x1369bdc covering 0x5669160..0x56693db. The entry clears the captured
pointer after loading it. Null branches to the unwrap failure at 0x5669300.
The TLS worker pointer must be nonzero. The opposite path at 0x56692e2
references the 54-byte assertion at 0x928cb4. The valid path passes
rsp+0x20 and the captured pointer to 0x5444fa0 at 0x56691a9.

At 0x56691cc the old word at job+0x10 distinguishes these cleanup paths.
The 2^63+1 sentinel skips cleanup. At or below 2^63 the old Arc count
is decremented, with a last-owner slow path at 0x5a8b8e0. A capacity
of zero or 2^63 skips deallocation. Other tags above the sentinel enter
a dynamic drop via the table at job+0x20, with allocation size and
alignment at table+8 and +16. The modeled Rayon JobResult explains
these as empty, success and panic cases respectively. The panic payload's
concrete type and runtime drop destination remain unknown.

The handler at 0x56693a8 calls 0x5bb19f0 via 0x64dfe88, decrements the
global panic counter and the TLS count and clears the adjacent TLS byte.
It rejoins the same replacement path with tag 2^63+3. At 0x5669260 the
five result words are written at job+8 through +0x28. The status exchange
at 0x56692a2 writes 3 at job+0x38. Only a prior 2 calls 0x5bc0de0.
The symbol identifies this as Sleep::wake_specific_thread. The byte at
job+0x48 controls retention and release of a registry Arc across the wake.
No execution, scheduling or race claims follow from this static comparison.

## Implementation and comparison

[build.sh](build.sh) compiles the independent pool model with rayon-core
1.12.1. The one change to its four-CGU ThinLTO build is a probe crate
inline threshold of 481, with LLVM remarks enabled. At 480 the two job
callbacks both leave the JobResult drop outlined and the SpinLatch
callback measures 408 bytes. At 481 the LockLatch callback inlines that
drop and the remaining SpinLatch use receives the last-call discount.
The threshold is a reproduction parameter. The original build flags are
unknown. The LockLatch callback itself is still unequal.

[census.py](census.py) pairs the complete 635-byte STT_FUNC with the
native FDE. [bodies.bin](bodies.bin) contains the unmodified compiler
body. [census.json](census.json) preserves raw differences, the negative
object, destinations and unwind records. Of one measured callback zero
are raw-equal and one is relocation-qualified. There are 568/635 equal
raw bytes and 552/552 equal outside fields. The 83 excluded bytes cover
20 four-byte fields and three opcode bytes of a register-preserving
GOTTPOFF IE-to-LE rewrite. The worker TLS offset is -0x488, as in the
inline worker. TPOFF32 fields use -0x460 with addends 0 and 8. The other
fields resolve to two direct calls, GOT slots, the assertion text and
two Locations. For the latter, compare the rayon-core source path suffix
without the build prefix and package version, plus line and column.
The FDE agrees outside the CIE, PC and LSDA pointers, with personality
slot 0x64efa28. All 72 LSDA bytes at 0x3bd0d4 agree.

[offline.log](offline.log) records two equal builds, 635 rejected low-bit
flips and two length changes. Only this vendored dependency instantiation
is proposed. The standalone builder, other callback, helper internals,
dynamic vtables, global layout and whole-component identity remain open.
No gate change. Next isolate the different old-result cleanup in the
LockLatch callback at 0x56615f0.

## Reproduce

From repository root on Linux x86-64, using fresh directories and cached
locked dependencies. Add --write to the first census command to regenerate
the exports. No probe binary is linked or run.

```sh
d=research/work-items/RE-012-node115-greeting-spin-5669160
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
for i in a b below; do
    mode=selected
    if [ "$i" = below ]; then mode=below; fi
    bash "$d/build.sh" "work/spin15$i" "$mode" >"work/spin-build15$i.log" 2>&1
    grep 'drop_in_place.*9JobResult.*7execute.*cost=' "work/spin-build15$i.log"
done
python3 -B "$d/census.py" --builds work/spin15a work/spin15b work/spin15below
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_snapshot_handoff115 tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
