# RE-012 #3927 | Shared state and hash result at 0x5484670

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b6747aa7f3 plus the greeting reader in this submission. Static only.
The question is how the cold quorum check obtains its 128-byte result and
which tree remains live when a digest operation unwinds. Count this once
under ABCI for state-root production shared with the hardfork read.
The native source path remains unknown. No acceptance change.

## Evidence

All addresses are linked ELF VAs. The unique intersecting FDE at
0x1352d58 covers [0x5484670, 0x54848d5). Six E8 references in .text
fall within five caller FDEs.

| Caller start | Calls |
| --- | --- |
| 0x4fc3490 | 0x4fc361c, 0x4fc3764 |
| 0x5444cb0 | 0x5444cdf |
| 0x5660430 | 0x56604a0 |
| 0x566b2d0 | 0x566b340 |
| 0x59ed8f0 | 0x59ed94a |

The [hardfork read](../RE-008-hardfork-hashes-115/) and
[cold quorum pair](../RE-012-node115-quorum-jobs-565cfe0/) share
this code. The worker reads the box at RSI and saves its +0x28 word.
0x54846a3 calls 0x4e48ee0 with a zero option word and ECX=1. The
result supplies two owned byte buffers and a trailing word. 0x54846e5
uses the inner pointer and EDX=1 to call 0x4e46090. 0x54846f7 passes
the temporary to 0x64e7820 (0x41c5140). After its release the first
buffer's pointer and length, a pointer to a digest copy and a pointer
to the saved height go to 0x452aab0 at 0x54847aa. See the
[L1 hash input](../RE-008-l1-hash-input-115/) for the interpretation.

| Output offset | Modeled value |
| --- | --- |
| +0x00, +0x18 | State and auxiliary vectors |
| +0x30, +0x38 | Unidentified word and height |
| +0x40, +0x60 | L1 hash and ABCI root digest |

The digest landing pad at 0x5484827 calls 0x563a8e0 on the whole
temporary. In contrast a failure inside the 48-byte row walk resumes
at 0x548484b with the next row. The calls at 0x548472d and 0x548485c
both select 0x5b26420. Nonzero capacity releases 48 times capacity
through 0x64df4a0. The outer cleanup at 0x5484885 separately checks
the auxiliary and first capacities in that order. This explains the
second buffer's ownership without identifying its contents.

## Implementation and comparison

[node.rs](node.rs) models the worker. The four external operations
encode, tree, digest and combine are opaque ABI probes with possible
unwind edges. [l1.rs](l1.rs) uses the MIT [reduction layout](../../../src/node115-abci/src/abci_hash.rs).
The Rust option type and helper names are hypotheses. No helper body,
caller, source crate or original build configuration is claimed here.

Two Rust 1.95.0 ThinLTO builds give the same 613-byte STT_FUNC.
[census.json](census.json) retains its unplaced bytes, 15 RELA fields,
mismatch offsets, both exception records and the two rejected builds.
558/613 bytes agree initially and 553/553 outside the four-byte fields.
[census.py](census.py) resolves symbols before opening the ELF. It
uses the above prior worker observations, [reduction placements](../RE-009-node115-abci-reduction-placement/)
and their runtime bindings. Each zero field takes S + A − P with
A = −4, S the direct destination for PLT32 or slot for GOTPCREL.
The remaining slots are 0x64df4a0 → 0x635de30 and 0x64df4c0 → 0x1680cab.
Both unwind calls use PLT 0x63f0a50. [bodies.bin](bodies.bin) is the
placed compiler output. One raw-equal body after placement, 613/613,
zero masks. This tests a known layout. It does not predict link order.

CFI matches excluding the CIE, start and LSDA pointers. The personality
slot is 0x64efa28 → 0x5cad7b0. All 56 LSDA bytes at 0x3aac74 agree.
No direct literal or vtable references occur in this worker. Global
unwind layout, helper data and indirect calls inside helpers stay open.
Each byte flip, two length changes and nine incorrect bindings fail.
Using the alternate 0x2312020 row drop passes a masked comparison and
fails placement. The cold threshold 15 build gives 554 bytes. Default
visibility with v0 symbols keeps 613 bytes but misses 241 outside fields.
Next compare the two cold callers' capture loads and spills against
this shared result layout.

## Reproduce

Run from the repository root on Linux x86-64 with cached locked inputs.
The pinned compiler uses the unstable visibility option for the model
crate only. Four CGUs, opt-level 3, checked overflow, ThinLTO and
linker=true. No generated program or capture is executed. Use fresh
output directories. Add --write to the first census command to refresh
the packet exports. See [offline.log](offline.log) for tool versions and checks.

```sh
d=research/work-items/RE-012-node115-quorum-worker-5484670
CARGO_TARGET_DIR="$PWD/work/locks10" cargo +1.95.0 build --offline --locked --release -j4 --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
for i in A B cold public; do
    mode=$i
    case $i in A|B) mode=selected;; esac
    bash "$d/build.sh" "work/qworker18$i" "$mode"
done
rustc +1.95.0 -vV
python3 -c 'import elftools,sys;print(sys.version,elftools.__version__)'
python3 -B "$d/census.py" --builds work/qworker18{A,B,cold,public}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node_runtime_cold_quorum_closure_115 tests.test_hardfork_hashes_115 tests.test_l1_hash_input_115 tests.test_abci_reduction_placement_115
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
