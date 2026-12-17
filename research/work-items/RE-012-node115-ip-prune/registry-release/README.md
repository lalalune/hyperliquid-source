# RE-012 #3911 | Which registry survives each constructor failure?

Network transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Analysis base cb9a79f1d4f819f4add9bdaf461f7b18af00238a. Static ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Records](results.json) connect two unregistered cleanup callers to both storage helpers in [pruning](../README.md).
- Test results: Two independent builds agree. Each rejects ten relocation shifts and 221 individual byte changes. Both Rust tests pass in each build.
- Runtime logs: [Offline output](offline.log). Only synthetic Rust projections ran.

At 0x47715b0 in the 1402-byte constructor FDE, RDI points at rsp+0x50,
the empty map initialized at 0x477114e. At 0x477120e the lock byte
at rsp+0x90 precedes the copied state by eight bytes. Cleanup at
0x4771614 passes that lock instead. The two callees test the capacity
niche at +0 and +8. The tree goes to 0x4766fc0 at the next word.
The compact path calls 0x476bc90 on the map itself and deallocates
capacity times 32 bytes on both return and unwind unless capacity is
zero. The helper identities follow the prune packet and registered
target hashes. The observed two-run release and Arc finalizer there
motivate wrapped-head tests with one shared semaphore.

## Reproduce

Run from the repository root with Python 3.12.3, Capstone 5, rustc
1.95.0 and cached crates. Use empty build directories. The historical
admission lock lacks checkpoint-clock-text and zmij in the current
latency dependency graph. The isolated probe.lock retains the versions
and adds those path dependencies. Build only dependencies via a blank
driver, then compile ring.rs against the resulting libraries.

```bash
p=research/work-items/RE-012-node115-ip-prune/registry-release
mkdir -p work/permit3911/src
sed 's|../../../src/|../../src/|g' research/work-items/RE-012-node115-ip-admission/Cargo.toml >work/permit3911/Cargo.toml
cp "$p/probe.lock" work/permit3911/Cargo.lock
echo 'fn main() {}' >work/permit3911/src/main.rs
for d in work/ia3911a work/ia3911b; do
  CARGO_TARGET_DIR=$d CARGO_BUILD_JOBS=4 cargo +1.95.0 build --manifest-path work/permit3911/Cargo.toml --release --locked --offline
done
python3 -B "$p/replay.py" work/ia3911a work/ia3911b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

[Independent Rust](ring.rs) models the ring with a head in the vector
length and an explicit count. The guard releases the wrapped prefix.
Tests cover every valid head and count for capacities 0, 1, 2, 7 and
64 and trees on either side of 32 and 64 in both ownership states.
These are reference-count tests, without forced allocator failures.
The projected ring destructor clears count and measures 378 versus
394 bytes. Bind that call to the separately registered specialization.
No claim for this helper's codegen, the original types or LSDA.

With both inline thresholds at 150 the mutex cleanup delegates in nine
bytes. At 250 both complete STT_FUNCs have unique FDE hits after signed
S+A-P linking of zero PLT32 and GOTPCREL fields. No masks. Proposed
rust-core transport registrations in [placed.hex](placed.hex), offsets
in decoded bytes, are 0x4770730 registry at 0 (89 raw, 109/109 placed)
and 0x47702e0 locked registry at 109 (93 raw, 112/112 placed).
No first-party or gate credit. The 902/1402 constructor mismatch
remains. Next trace the boxed name's methods at 0x6496578.
