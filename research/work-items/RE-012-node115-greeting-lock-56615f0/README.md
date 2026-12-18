# RE-012 #3927 | How does the LocalKey job return a snapshot?

Node-runtime research allocation, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e8398345f8 plus the [pool](../RE-012-node115-greeting-pool-59ea8a0/),
[worker](../RE-012-node115-greeting-worker-59ebeb0/) and
[SpinLatch](../RE-012-node115-greeting-spin-5669160/) packets.
Static only. Linked ELF virtual addresses, ends exclusive.

## Evidence

At 0x4f0d546 the LocalKey path loads callback 0x56615f0..0x56617f2 into
rsi for submission. The only overlapping FDE starts at 0x1368934.
The first word of this job points to the latch. The callback takes the
capture at job+8, clears that slot at 0x5661602 and branches on null to
unwrap failure. The worker check uses fs:[-0x488]. The assertion text
at 0x928cb4 is shared with the SpinLatch callback but the Location
at 0x64a88b0 identifies registry.rs line 521 column 21.

On success 0x566163b calls 0x5444fa0. The result at rsp+0x20 is five
words. The panic landing at 0x56617bf calls through 0x64dfe88, decrements
the global count and fs:[-0x460], clears fs:[-0x458] and rejoins the
old-result cleanup at 0x566165e. The modeled JobResult places the
discriminating word at job+0x18. As in the other callback, 2^63+1
skips destruction, values through 2^63 release an Arc and possibly a
buffer, and higher nonempty tags take the dynamic drop path. The normal
publication at 0x56616f2 writes job+0x10 through job+0x30 then loads
the latch pointer and calls 0x565be80 at 0x566170e. The cleanup landing
at 0x566178c writes the result before entering the abort guard. The
indirect drop target, actual panic payload and runtime interleavings
remain unknown.

## Implementation and comparison

[build.sh](build.sh) reuses the independent Rust models and the pool
packet's four-CGU, checked overflow, PIC and ThinLTO settings. A second
job keeps two uses of the latch setter. With LLVM's inline memory access
cost set to 20, the result drop costs 615 and the latch setter costs
625 against a probe threshold of 620. The driver cold callsite threshold
of 55 gives 514 bytes. Without the driver adjustment the result is 488
bytes. These are reproduction choices, with no claim that #115 used them.
The earlier default model's 593-byte mismatch remains in the pool packet.

[census.py](census.py) checks two fresh exports, the callback reference,
STT_FUNC, FDE, relative slots, both direct calls, the assertion and
Locations. Source paths compare the rayon-core suffix without the build
prefix and package version, plus line and column. The complete
[bodies.bin](bodies.bin) has 455/514 raw bytes equal. Of one callback
zero are raw-equal and one is relocation-qualified. All 443 bytes outside
17 four-byte fields and the three-byte register-preserving GOTTPOFF
IE-to-LE rewrite agree. Both TPOFF32 fields have base -0x460, with
addends 0 and 8. The FDE agrees outside CIE, initial PC and LSDA pointers.
The personality slot is 0x64efa28 and all 60 LSDA bytes at 0x3bc450 match.
[census.json](census.json) retains the raw offsets, operands and negative
object. [offline.log](offline.log) records 514 rejected one-bit changes
and two length changes.

Allocate the callback once to vendored-crates. The separately registered
setter node115-conc-w17-565be80 has the expected 305-byte extent and
receives no new credit. No integrated helper, placement, unwind or gate
claim. Next isolate the LatchRef job destructor at 0x4f2f520.

## Reproduce

From repository root on Linux x86-64 with the locked dependencies cached,
using fresh output directories. Add --write to the first census invocation
to regenerate the exports. No executable is linked or run.

```sh
d=research/work-items/RE-012-node115-greeting-lock-56615f0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in a b default; do
    mode=selected
    if [ "$i" = default ]; then mode=default; fi
    bash "$d/build.sh" "work/t15final$i" "$mode" >"work/lockbuild15$i.log" 2>&1
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
grep -E '(drop_in_place.*9JobResult.*8Snapshot|Latch3set).*LatchRef.*7execute.*cost=' work/lockbuild15a.log | head -2
python3 -B "$d/census.py" --builds work/t15finala work/t15finalb work/t15finaldefault
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_abci_snapshot_handoff115 tests.test_abci_greeting_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
