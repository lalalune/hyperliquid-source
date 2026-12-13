# RE-009 · Block execution, checkpoint publication and compiled comparisons

Component `abci` on Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The source base was `043140db1f03cf49f10d462436a5f385ad28abb3` plus the local reconstruction changes. No captured program ran. No key, chain, network or production state was used.

The question was whether the selected compact block path could consume prepared items and earlier quorum rows, retain the correct histories, and return both the raw and linked checkpoint data in the observed order. This packet also tests the compiled restore and raw writer boundaries. **The full identity gate remains open.**

## Evidence

Addresses are link-time ELF VAs. [Instructions](instructions.tsv) contains 752 selected instructions, encoded bytes and containing FDE starts. [Ranges](ranges.tsv) preserves the FDEs from the [diagnostic inventory](../RE-009-node115-abci-closure/README.md) and the first-party ABCI windows compared here. Bounds come from .eh_frame and are cross-checked against .eh_frame_hdr. Diagnostic references constrain attribution but do not enumerate every source function.

### Block and state observations

* At `0x5a04ec3..0x5a04f59` the active freeze check precedes rounds, the two parent words, row counts and chain tag. `0x5a04fe9` calls `0x5483850`. The current and previous clocks at +0x60 and +0x6c rotate only for a strictly later signed date and unsigned second/nanosecond tuple. Height saturates at +0x28, round changes at +0x30 and the selected action initializer gets index (1,0). See the [begin stores](../RE-017-node115-begin-replay-stores/README.md) for intermediate and mirror stores outside the logical state.
* The [group and item path](../RE-017-abci-preflight-result-115/README.md) calls `0x560dca0` at `0x5867ade` and `0x54848e0` at `0x5867742`. Each reached check stores the saturated attempt count at +0xb40 before slots `0x64e7ee8/0x64e7ef0`, and increments +0xb48 for low tag 0x1a2. A false group flag emits 0xc6. The handler tries the inline key, the separately supplied descriptor key and then the inline key through slot `0x64e4f18`. Fallback must equal 1 or the result code is 0x36. Both ordinary rejection and completion consume one item index. The low dword tag decides whether to preserve the high bits or initialize (1,1).
* The begin and finalizer calls are distinct. `0x548bf13` drains state +0x3d98 and `0x548bf4b` drains +0x3e50. The moves at `0x548c019..0x548c04a` and `0x548c1ff..0x548c239` place two triples at output +0x18 and +0x30. Their 0x68-stride rows separately advance the optional unsigned maxima at context +0/+8 and +0x10/+0x18. Empty vectors preserve prior values. The mode-2 branch wraps its separate shared-height increment at `0x5a05601`, checks the reread and bypasses the maxima and comparisons on equality. The implementation assumes a stable pointer and no intervening writers.
* Slot +0x280 receives the second vector's quorum lines before the comparison loop. `0x5a05cc8` selects the raw history at +0x400. `0x5a05d28` takes the mismatch diagnostic before either split or successor publication. The ordinary continuation splits +0x3e0 at `0x5a0584e`, then +0x400 at `0x5a05ee3`, each at its own saturating successor. The key u64::MAX survives a split there. These heights differ from the tracker's selection watermark. Recheck at `0x5afa4d0` sets the seal using the promoted height before the saturating 50,000 cutoff.
* Constructor site `0x5a0901f` and successor site `0x5a05fc9` share `0x5a07ec0`. The [selector](../RE-009-node115-paired-raw-root-preflight/README.md) can skip, publish only a raw digest, or additionally serialize on a freeze or the fixed 10,000-height interval. The equal freeze wins the token choice. A reached zero divisor is reported as an error. `0x548db1a` calls through `0x64e7820` to `0x41c5140`, then `0x548dbf9` emits the raw hash record. Publishing the raw value at `0x5a07fe5` precedes serialization at `0x5a0801e`.
* `0x5a080b9` calls `0x452aab0`. Both selected calls there reach `0x457cf60`. The [linked computation](../RE-017-abci-linked-commit-115/README.md) is BLAKE3(BLAKE3(serialized bytes) || raw digest). `0x5a08267` publishes it to +0x3e0. The output change byte at +0xf8 reflects old versus new canonical freeze options. At `0x5a6db30` only a present fixed-height result reaches the task flag, freeze and queue checks. The projected queue record is little-endian height and 32 linked bytes. Queue acquisition, retry and notification remain outside this model.

[History calls](history.tsv) pairs the 1,868-byte native ranges beginning at `0x5a03fa0` and `0x5a046f0`. All remaining bytes agree after removing the 55 independently decoded four-byte PC-relative fields in each. Both insert before comparing the count with 51. The seven common and 43 specialized reverse steps select the inclusive fiftieth-largest cutoff, consistent with [raw retention](../RE-017-node115-raw-history-retention/README.md). The insert, step and split destinations differ. This native pairing receives no compiled-source credit.

### Implementation and checks

Independent Rust lives in [node115-abci](../../../src/node115-abci/src/engine.rs), [action execution](../../../src/node115-abci/src/actions.rs), [state](../../../src/node115-abci/src/state.rs), [raw history](../../../src/node115-raw-history-retention/lib.rs) and [replay](../../../src/node115-abci-checkpoint-replay-fixture/src/lib.rs). The existing clock, support, vote, handoff, JSON and BLAKE3 components supply their respective operations. Cargo locks reflect the actual path dependencies.

The compact-image constructor restores the two clocks, index and counters. Legacy synthetic states start with zero counters and no clocks. `apply_checkpoint_block` derives the count from prepared rows and the parent pair from state and block. The caller supplies prepared groups, external helper results, already-routed digest votes, timer eligibility, L1 finalizer heights, a reduction tree and exact serialized state bytes. Invalid tags in that vote-only slice are a fixture error. The callback must preserve the admitted height and round. The Rust API models successful helper returns and selected diagnostic exits. It does not reconstruct every action, the entire live state encoder, the native queue, all side effects on unwinding or runtime root parity.

The same [regression](../../../src/node115-abci/tests/root_history_order.rs) fails on the base and passes here. The split now derives its height from the drained rows without a caller override. The [action tests](../../../src/node115-abci/tests/action_execution.rs) and [checkpoint tests](../../../src/node115-abci/tests/checkpoint_execution.rs) cover the two counter stores, rejection and saturation, a compact image through freeze publication, mixed-height quorums, missing members, mismatch and serializer failure. [Independent vectors](vectors/src/main.rs) use blake3 1.8.5 on synthetic preimages. These validate composition without claiming a captured H/H+1 state pair.

### Compiled comparison

[Compiled records](compiled.json) and [complete source symbol bytes](bodies.bin) come from the two compile-only Rust probes. [Rebuild](rebuild.py) binds each local STT_FUNC to the complete ET_REL section and takes its relocations from that section's RELA table. The probes use ThinLTO, release optimization and checked overflow. None of the code bytes came from the target.

| Target | Candidate | Whole body comparison |
| --- | --- | --- |
| `0x564a680..0x564a6e5` | Rust 1.94.1, LLVM 21.1.8 | 101 bytes, 76 raw equal, 69/69 outside eight four-byte fields, relocation-qualified |
| Same restore boundary | Rust 1.95.0, LLVM 22.1.2 | 103 vs 101 bytes, alternative retained without counting the target twice |
| `0x2bb37c0`, `0x548d8c0`, `0x548dad0` | Rust 1.95.0 raw writer bridge | Each 445 vs 515 bytes, three registered extent mismatches |

The ELF .comment names Rust 1.95.0. The older compiler emitted the observed `test al,1` branch in this wrapper. The pinned compiler emitted a longer `cmp rax,1` branch. The restore probe models a one-pointer success/error ABI with a substitute file loader. Its ABCI Location at `0x64767d8` is state.rs:102:40. The second Location is node/src/hl_node.rs:346:66 at `0x64ab040`. The selected interval is counted once with the ABCI restore boundary. The unmasked bytes do not prove equivalence of the decoder at `0x422e410`, vtable at `0x64aad60`, Location data, cleanup or linked image. The bridge has differing recursive destruction code. No prefix comparison, artificial padding or truncation is used.

The [104 selected comparisons](ranges.tsv) comprise 101 relocation-qualified bodies (27,109 bytes, 23,698 raw-equal bytes, zero fully raw-equal bodies) and three unequal extents (1,545 target bytes). Of the 41 source-location FDEs, 12 are aligned and qualified (7,854 bytes), three have unequal extents and 26 lack comparisons (79,831 bytes). The other 89 selected comparisons sit outside that diagnostic set. Neither set establishes a complete module denominator.

[Operands](operands.tsv) records every direct external branch and RIP-relative field in the 130-range union. All 903 masks correspond to decoded fields, with 507 PC32, 251 PLT32 and 145 GOTPCREL fields. The displacement is measured from instruction end. [Destinations](destinations.tsv) records 824 distinct effective addresses, following an R_X86_64_RELATIVE relocation at that address where present. For data this may follow the first pointer of a record. Exact FDE starts get full hashes and other file-backed addresses get up to 16 prefix bytes. Register-only calls, arbitrary runtime dispatch and source-side destination identity remain unresolved. The negative controls flip a non-relocation byte and a masked displacement in memory. Only the second change survives the mask, and it changes the decoded destination.

## Reproduce

Run at repository root with Python 3.14, Capstone 5.0.7, the local Rust toolchains above and cached locked dependencies. Scratch builds and the isolated base archive use ignored `work/abci-identity`.

```sh
p=research/work-items/RE-009-node115-abci-checkpoint-execution
python3 -B "$p/verify.py"
python3 -B "$p/rebuild.py"
CARGO_TARGET_DIR="$PWD/work/abci-identity/vectors-final" cargo run --offline --locked --manifest-path "$p/vectors/Cargo.toml"
bash "$p/regression.sh"
bash "$p/check-rust.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes the base failure and fixed result, recompiled probes, mutation controls, independent vectors, focused tests, build hashes and integration checks. The final two clean ABCI release archives matched. A preliminary pair built against differing node115-db artifacts had identical ABCI object members but different Rust metadata. The reconstructed hl-node check emitted dependency warnings. Static host checks and the focused tests give no full-node equivalence or hosted CI claim.

No acceptance-gate change is requested. The next specific comparison is the recursive row drop at `0x5b26420` reached from `0x548dc2d`, alongside its live counterpart `0x2312020`. The writer's compiled slice cleanup and the native per-row cleanup still differ.
