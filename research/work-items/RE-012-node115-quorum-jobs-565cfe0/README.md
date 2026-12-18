# RE-012 #3927 | Cold-quorum job publication and cleanup

Node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a8951b7625 with the greeting pool reader in this submission.
The Rust model comes from the MIT [cold quorum packet](../RE-012-node115-cold-quorum-closure/)
at 64667fec4e. Static comparison only. No gate change.

## Evidence

Linked ELF VAs, end exclusive. Each interval intersects one complete FDE.

| Job | Incoming reference | Range | FDE | LSDA | Raw equal | Equal outside fields |
| --- | --- | --- | --- | --- | --- | --- |
| LockLatch execute | 0x4f0a767 | 0x565cfe0..0x565d221 | 0x1368010 | 0x3bbcec | 518/577 | 506/506 |
| SpinLatch execute | 0x59e845f | 0x5662cb0..0x5662f70 | 0x1368c94 | 0x3bc674 | 637/704 | 621/621 |
| LockLatch cleanup | 0x4f0a8fd | 0x4f2ea60..0x4f2eb40 | 0x130c5ec | 0x383dbc | 204/224 | 204/204 |
| SpinLatch cleanup | 0x59e85b3 | 0x5a40a00..0x5a40ae0 | 0x13a3b8c | 0x3e5134 | 209/224 | 204/204 |

The two existing scheduler windows at 0x4f0a710 and 0x59e83f0 load
callbacks into RSI and call the corresponding destructors on unwind.
The callbacks take three words from job+8 and job+0 respectively and
clear the first. Both test the worker TLS slot and call 0x5444cb0
at 0x565d042 and 0x5662d10. The panic locations identify
rayon-core/src/registry.rs lines 521 and 546 and job.rs line 119.

At 0x565d10d and 0x5662ddb, three scalar stores and four vector stores
publish 88 bytes at job+0x20 and job+0x18 respectively. The former
loads the latch pointer from job+0 and calls 0x565be80. The latter
exchanges 3 into job+0x78 and calls 0x5bc0de0 only if the old value
was 2. The nearby Arc increment and release depend on job+0x88.
The cleanup functions independently confirm the result offset.
With H = 2^63, the first word H skips release. A nonnegative signed
capacity selects the two-buffer case. Nonzero capacities at result+0
and +0x18 release pointers at +8 and +0x20 via GOT 0x64df4a0.
The other modeled variant H+2 uses the data and vtable at +8
and +0x10, invoking slot zero if present and reading size and
alignment from slots one and two. This supports Rayon's JobResult
with two byte vectors or a boxed panic. Dynamic payload types,
destructor targets and actual thread interleavings remain unknown.

## Implementation and comparison

[build.sh](build.sh) keeps the quorum probe reachable by address, copies
the 32-byte quorum hash through a byte array and adds a second pool use
for Vec destruction. That use keeps the LockLatch setter shared. The
inline cost of dropping the previous result is 723 and the cost of
inlining the setter is 755 with memory access cost 33. Threshold 735
separates them. These are reproduction parameters for a reduced model.
Removing the driver cold threshold of 55 produces 562, 679, 193 and
193 bytes. The two selected builds agree on all exports. None of these
choices establishes original compiler settings or the exact source types.

[census.json](census.json) retains original target hashes, raw difference
offsets, exported bytes, relocations, FDEs, LSDA and rejected candidates.
[bodies.bin](bodies.bin) concatenates the four STT_FUNC exports in table
order. All four are relocation-qualified, zero raw-equal. Count two
vendored-crates and two rust-core windows, no first-party credit.
[census.py](census.py) checks all 47 operands, including direct calls,
GOT destinations, the 54-byte assertion, path suffixes and coordinates.
Only object PC32, PLT32, GOTPCREL and TLS fields are excluded. Each
callback has a seven-byte GOTTPOFF relaxation to -0x488 and TPOFF32
operands at -0x460 and -0x458. The checker compares CFI outside the CIE,
start and LSDA pointers, checks personality slot 0x64efa28 and compares
148 exception-table bytes. It rejects 1,729 single-byte mutations, eight
length changes and both swapped cleanup candidates. The latter differ
at offsets 8, 53, 74, 83, 100 and 104 even outside relocation fields.

Two additional single-job comparisons remain unmatched. The hash copy
restores the register comparison and corrects the earlier 752/860 sizes
to 746/854 at 0x5444cb0 and 0x59ed8f0. Each has 16 unequal unmasked
bytes. The chain-byte load follows the two state-address instructions
in the model and precedes them in the node. The 16-byte spills at
rsp+0xa0 and rsp+0xb0 are exchanged. No masks or registration credit
for those differences. Next isolate the order of scalar replacement
and scheduling across the state call. Computation and verification
callees remain stand-ins. Full linking, helper identity, vtable,
TLS and whole-component unwind equivalence remain open.

## Reproduce

At repository root on Linux x86-64 with cached locked dependencies.
Rust 1.95.0, four CGUs, checked overflow, opt-level 3, ThinLTO, linker=true.
No node, visor or generated executable runs. Use fresh output directories.
Add --write to the first census command to regenerate the exports.
[offline.log](offline.log) records the checks.

```sh
d=research/work-items/RE-012-node115-quorum-jobs-565cfe0
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
CARGO_TARGET_DIR="$PWD/work/ray12" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-002-node115-deps-wave-join-owners/Cargo.toml -p rayon-core
for i in A B warm single; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" "work/qpack17$i" "$mode" >"work/qpack17$i.log" 2>&1
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
grep -E '(Latch3set|13drop_in_placeI.*9JobResultNt.*3OutEE).*7execute' work/qpack17A.log | sed 's/.*(cost=/(cost=/'
python3 -B "$d/census.py" --builds work/qpack17{A,B,warm,single}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node_runtime_cold_quorum_closure_115 tests.test_node_runtime_node_error_release_115 tests.test_node_runtime_replay_cold_quorum_load_115 tests.test_rayon_bridge_jobs_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
