# RE-001 #3914 · AgentTracker JSON object and sequence readers at 0x1ed1180 and 0x40b9cd0

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, based on 99dbb52ccc and [the ordered pending-removal probe](../RE-001-agent-pending-3029af0/).
The [inventory](../RE-001-i3914-l1-shared-denominator/inventory.tsv) places both
reader FDEs in l1-shared. All addresses are ELF VAs with exclusive ends.

## Evidence

Do the MessagePack state types also explain the two JSON Exchange forms?
The [restore analysis](../RE-010-node115-agent-tracker-restore-link/) traces
both into the same record. The check decodes the direct calls at 0x1d81d5f
in 0x1d7f620 and 0x1f2c2fd in 0x1f2bd40. Both reach 0x1ed1180.
The [object](../RE-010-node115-agent-tracker-object-form/) and
[sequence](../RE-010-node115-agent-tracker-sequence-form/) analyses give
the order below. Each pair of calls now resolves to one rebuilt field
reader in the same compilation. These are direct edges inside the parent.

| Field | Object call | Sequence call | Callee | Bytes equal outside fields |
|---|---|---|---|---:|
| user_to_main_agent | 0x1ed17f0 | 0x1ed1b05 | 0x1e363c0 | 581/581 |
| user_to_extra_agents | 0x1ed16e3 | 0x1ed21bd | 0x1e2c090 | 872/872 |
| agent_to_user | 0x1ed176a | 0x1ed236a | 0x1e30f40 | 583/583 |
| address_to_nonce_set | 0x1ed1953 | 0x1ed2a5b | 0x1e2e860 | 739/739 |
| user_to_pending_agent_removals | 0x1ed1877 | 0x1ed2e87 | 0x1e33cd0 | 754/754 |

## Implementation and comparison

[build.sh](build.sh) adds a serde_json::from_str entry to the two independent
Rust models already used by the preceding packet. The transparent Vec
produces 11,642 bytes. Splitting element and allocation destruction as in
owner.rs gives an exact STT_FUNC extent for [0x1ed1180,0x1ed3f0e).
The pending map uses BTreeSet of (Address, Time). The match supports the
layout and cleanup pattern. The original source declaration is unknown.

The first registered comparison covers 11,662 bytes. 10,913 positions
are raw equal. All 10,879 outside 195 four-byte relocation fields match
with one checked GOTTPOFF initial-exec to local-exec relaxation at +4403.
The target loads -1104 into RBX at 0x1ed22b0. The comparator checks the
psABI instruction rewrite. The source FDE program after pointer fields
and 444 LSDA bytes agree. The jump table has equal relative arms.
The code checks memcpy and unwind imports, local GOT destinations, the
empty hash table, the expected string and two vtable layouts, including
the rebuilt method at 0x292d510. It compares the accessor at 0x1d92440.
The shared Expected formatter at 0x5c4f180 remains an address observation.
The serde_json read.rs Location is 597:9 in the source and 570:9 in the target.

[The census](census.json) retains source relocation rows, destinations,
raw hashes and per-helper results. [The log](offline.log) lists callee,
source and target lengths, equal non-relocation bytes when qualified,
then source and target call counts. 30 of 31 distinct direct internal
callees qualify. The 13 calls to 0x1d75420 correspond to peek_error,
207 bytes in the build against 102 in the node. The matching 1,259-byte
destructor at 0x1daf500 gets no separate credit. The checks reject a
changed entry, final unmasked byte, TLS opcode, missing field and both
one-byte extent changes. A changed displacement can survive masking
and is separately distinguished by the decoded destination.

## Second reader and code generation

0x3efd76b in 0x3efb050 and 0x4090ec9 in 0x40908e0 call
[0x40b9cd0,0x40bcb47). Adding two [IO cleanup users](../RE-001-hyperliquidity-1a5d780/cleanup.rs)
to the transparent model gives 11,690 bytes, 205 short. Comparing
complete direct callees in this control gives unique candidates for
29 of 30 internal destinations. Its one GOTTPOFF field and five calls
to LocalKey::with differ from the five TLS loads and one call in the ELF.

The target loads -1104 at 0x40badc1, 0x40bae3e, 0x40bb117,
0x40bb3ac and 0x40bb927. Five indirect calls use 0x64e1c98,
which resolves to 0x5c9fd80. This 48-byte hashmap_random_keys
adapter and its 1,397-byte getrandom callee at 0x5c9fdb0 match
the same build outside relocation fields. The separate LocalKey call
at 0x40bbb2c reaches 0x3f13310 via a direct call with the accessor
slot 0x647b330. Its relocated method at 0x3f1a8a0 also matches.

Following [the Hip3 comparison](../RE-010-dex-hip3-json/), the second
library build enables line tables. [inline.txt](inline.txt) requests
LocalKey::with and Storage::get_or_init_slow inlining for five defaults
and keeps hashmap_random_keys separate. LLVM supplies the callsite
strings. These are chosen compilation controls. The original flags
and inlining decisions are unknown. No instruction or data bytes
are supplied by the replay file.

For the remarks experiment replace the final replay option with
`-Cllvm-args=-inline-cold-callsite-threshold=56 -Cllvm-args=-pass-remarks=inline`.
This gave 12,439 bytes. Select the LocalKey and slow initializer
remarks for the AgentTracker StrRead caller, replacing the cost and
threshold with requested inline. Exclude the pair at :8:5 in visit_map.
Reverse the hashmap_random_keys into get_or_init_slow remark for seq
to requested noinline. Leaving the other defaults out one at a time
gave 11,943 and 11,909 bytes for the other map sites and 11,915,
11,897 and 11,889 for the sequence sites. Only the selected build
reproduced the observed call field at +7773 and complete extent.

The second comparison has 11,120 raw equal positions in 11,895 bytes.
All 11,096 outside 196 fields agree with five checked TLS rewrites.
The relative jump table, FDE program and 436 LSDA bytes agree.
29 of 30 direct internal helper bodies qualify, including 0x3f3c7e0.
The remaining 13 calls reach 0x3ef1a90, another 102-byte peek_error
against 207 bytes in this build. The control log uses whole-callee
search without aligned sites. The two registered parents use exact
relocation positions for every direct internal call.

| Field | Object call | Sequence call | Callee | Bytes equal outside fields |
|---|---|---|---|---:|
| user_to_main_agent | 0x40ba341 | 0x40ba655 | 0x3fbd7c0 | 662/662 |
| user_to_extra_agents | 0x40ba233 | 0x40bacc8 | 0x3fc49c0 | 909/909 |
| agent_to_user | 0x40ba2ba | 0x40baf0e | 0x3fcbb30 | 664/664 |
| address_to_nonce_set | 0x40ba4a3 | 0x40bb607 | 0x3fd0ff0 | 815/815 |
| user_to_pending_agent_removals | 0x40ba3c7 | 0x40bba3c | 0x3fcbe40 | 814/814 |

## Limits

The two builds agree on entire object function bodies and comparisons.
Line-table paths affect LLVM promotion suffixes. The saved relocation
names number distinct trailing .llvm.N module IDs in first-use order
within each body. Raw code, symbol stems, offsets, kinds and addends
remain unchanged. Only the two parents are registered. No helper
or twin credit. These are separate build contexts. A single integrated
build, transitive calls, final placement, path strings, complete vtables,
personality linkage, unwind closure and the component denominator stay
open. No gate change. Next isolate the position_of_index call boundary
in the two peek_error helpers without changing either parent.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, GNU binutils and Rust 1.95.0. Locked offline
dependencies, opt-level 3, overflow checks, eight library and two driver
codegen units, ThinLTO with save-temps and linker true. No node execution.

```sh
set -eu
d=research/work-items/RE-001-json-agent-1ed1180
(cd "$d" && sha256sum -c MANIFEST.sha256)
for label in l1i147a l1i147b; do
    bash research/work-items/RE-001-agent-seq-180fd00/build.sh "$label"
    bash research/work-items/RE-001-agent-pending-3029af0/build.sh "$label"
    bash "$d/build.sh" "$label"
done
python3 -B "$d/verify.py" work/l1i147a work/l1i147b >work/agent147.log
cmp "$d/offline.log" work/agent147.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$d" --verify
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(1ed1180|40b9cd0)'
objdump -d -Mintel --start-address=0x1ed1180 --stop-address=0x1ed3f0e artifacts/node/115/hl-node
```

Use fresh build labels or reuse the two complete pending-removal builds.
To regenerate, append --write to verify.py, update the packet manifest,
run census.py with --register and regenerate with make catalogue.
