# RE-005 #3912 · Why chain_ext cites both startup pollers

**The two pollers are runtime consumers of a chain-specific set.** The action-wire mapped inventory picked them up through a comment in `src/l1-shared/src/chain_ext.rs`. Their outer resume tables, four executor calls and startup children independently support the existing node-runtime lead. The Rust comparisons below cover the membership loop and four cache cleanup functions reached from the two pollers. Neither whole poller is reconstructed here.

Linux x86-64 node #115, ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF VAs and ends are exclusive. The captured ELF was only read as bytes. No private keys, live data or peer connections entered the probes. The only test executable run by these probes was built from [gate.rs](gate.rs).

## Boundaries and ownership

[Inventory rows and input hashes](inventory.json) are frozen at `3ec973d625a1aced38545d4d46000651ed099323`. The packet was prepared on a detached lane after `35d7bcf827a83969556747fdc27aea411b9ef6fb`. The Rust chain file is identical at the two revisions. Its lines 110–116 cite both addresses in an explanation of the tag-3 gate. Both mapped rows have only the source-citation flag. Neither occurs in the action-wire function or owned set, or in the l1-shared mapped inventory.

| Property | A | B |
|---|---|---|
| Full unwind extent | `0x2aeaef0..0x2af0654` | `0x2cb6500..0x2cbbbdf` |
| Bytes / decoded instructions | 22,372 / 3,833 | 22,239 / 3,815 |
| Executor FDE | `0x2ae41e0` | `0x2cde430` |
| Mode 1 call / mode 2 call | `0x2ae548c` / `0x2ae4627` | `0x2cdf58b` / `0x2cde6f4` |
| Startup call → child | `0x2aec151` → `0x2af0660` | `0x2cb7771` → `0x2cbbbe0` |
| Node / info-server distinct Locations | 17 / 6 | 17 / 7 |
| State tables / decoded entries | 10 / 47 | 11 / 51 |

Every FDE above is in the pinned runtime function inventory as B, own-location-majority. The earlier double-claims table records node-runtime as the lead with inlining uncertainty. Consensus mapped B as a bracketed residual. The conclusion here is about these two consumers. Names and inlined locations alone cannot assign ownership. No inventories, source claims or gates change.

[gate_pair.py](gate_pair.py) checks every possible little-endian rel32 position in `.text` for the two pollers, the 32-byte gate object and four cleanup functions, allowing up to eight trailing immediate bytes. It decodes the containing FDE from its start before accepting the operand. Of 49 candidates, 34 survive. There are four calls to the pollers, twelve gate references, twelve calls to the vault drop and six to the driver drop. Twelve rejected positions point to the previous object's state at `0x64fdba8`. No `.rela.dyn` RELATIVE addend names these starts or the gate object. This census does not exclude computed pointers, indirect dispatch or references to other entry points.

The executors put mode at +0x248, chain at +0x290 and zero at +0x291. Both pass a future at +0x220. A nonzero AL from the child sets the parent state at +0x21a to 3 for mode 1 or 4 for mode 2. The executor returns AL 1 in A and 2 in B. The corresponding parent table entries resume at the receiver setup, skipping the initial stores. Only the first five executor entries are needed here. The paired executor resume panics identify `node/src/hl_node.rs:165:47`. Child state +0x71 has both resume panics at `node/src/hl_node.rs:405:97`. Its state zero copies +0x70 to +0x72 and the 16 bytes at +0x28 to +0x38.

## Whole-body and branch comparison

[Poller records](pollers.json) include raw body hashes, full decoded extents, Locations, tables, guard edges, rejected xrefs and call multiset differences. [Calls](calls.tsv) retains all 733 sites. A has 113 direct, 208 RELATIVE-slot, 21 dynamic-symbol and 26 register or register-memory calls. B has 114, 205, 19 and 27 respectively. Unresolved callback operands are retained as operands.

There are 2,919 equal bytes at the same offsets within the shorter body. A descriptive Python SequenceMatcher alignment of mnemonics with autojunk disabled aligns 3,658 instructions, of which 2,151 have identical bytes. The edit list stores tag, A start/count and B start/count. This is a direct comparison between linked targets. It supplies no normalization mask or compiled placement.

Following [the mode partition](../RE-012-i3927-poller-mode-partition/README.md), subtract the join closure from the mode-test fallthrough closure. Follow local branches, assume calls return, stop at indirect jumps, and omit exception edges. All 228 instructions per validator-only region pair by order. All 20 explicit branch edges and all fallthroughs agree under that pairing, including the join and the shared error exit. The 13 calls have equal targets or operands, with one unresolved `[rax]` callback. Exactly 109 instruction encodings agree. The records preserve 76 stack-operand differences, all 22 other RIP-reference pairs and distinct data resolutions. The two error vtables have distinct drop addresses `0x2aadfb0` and `0x2c94df0` with identical eight-byte bodies. Their size, alignment and formatting method agree. This comparison does not establish full stack aliasing or callee behavior.

[gate_states.py](gate_states.py) bounds each adjacent signed-dword table by the next table, checks the last boundary, and verifies both panic slots against a common Location. Ten state signatures pair by offset, entry count and Location. B has one more table at `0x60bbcc`, indexed by +0x1ac8. A calls `0x2a6a660` at `0x2aed9d1` with a frame at +0x1ab0. Its +0x18 state and the extra table in B both identify `info_server/src/abci_state_info_handler.rs:693:1`. State 4 of +0x13d9 resumes the outlined call in A and reaches this table in B.

Both paths use the 20-byte `outcome_meta_compute` label, construct a 32-byte object with vtable `0x6442ba0`, and invoke its +0x18 method `0x29780e0`. B factors allocation through `0x2978090`. Both retain the data and vtable at +0x1ab8 and +0x1ac0, store 3 on pending and 1 after ready cleanup. The outlined comparison tests signed overflow of zero minus the result, which occurs only for `0x8000000000000000`. B compares directly with that value. These observations support an inline versus outlined implementation of one nested poll. They do not imply that all other state bodies coincide.

## Gate semantics and compiler comparison

For the observed modes, 2 bypasses this block. Mode 1 enters validator setup. After successful setup, tag 3 reaches the public-set check. A match bypasses the assertion. Exhaustion requires all five output flags clear and the optional clearinghouse-state output absent. The 180-byte assertion identifies `node/src/hl_node.rs:453:17`. Earlier [chain field](../RE-015-node115-locus-chain-field-and-gate/README.md), [selectors](../RE-015-node115-chain-set-selectors/README.md), [executor](../RE-012-node115-cli-poller-resume-state/README.md), [handle](../RE-012-i3927-poller-handles/README.md) and mode packets established portions of this behavior. The pinned `src/hl-node/src/validator_config.rs` already models the assertion. Here the membership loop, typed helpers and composed differential provide separate checks.

Two clean builds in [objects.json](objects.json) repeat the following previously placed helpers. The initializer uses BTreeSet and five named constants from chain_ext. The iterator uses the observable key of a BTreeMap with unit values. The erased original generic types remain an inference.

| Helper | Complete bytes | Raw equal | Fixed equal | Rust ELF fields |
|---|---:|---:|---:|---:|
| `0x46e8b90` gated initializer | 1,335 | 1,271 | 1,271 / 1,271 | 16 |
| `0x2387b20` iterator | 534 | 518 | 518 / 518 | 4 |

Only PC32, PLT32 and GOTPCREL fields emitted by rustc are separated. Check the first key in three immediates and four more by literal references. The two iterator Location records resolve to `library/alloc/src/collections/btree/navigate.rs` lines 534 and 161 after dropping the toolchain prefix. Prior placements are [initializer](../RE-010-node115-l1-shared-wrappers-identity/README.md) and [iterator](../RE-002-node115-wave20-mono-link/README.md). Direct array indexing yielded a short 1,308-byte initializer. An earlier 16-unit iterator probe gave 502 bytes. Both failures remain in the log.

The 348-byte Rust probe has a 53-byte loop corresponding to 63 bytes at `0x2aeb9b0` and `0x2cb6fd0`. Eight of thirteen instructions have identical encodings. Two stack references, two branches and one call differ. Rust uses a five-byte tail trampoline to the iterator where the target calls it directly. This is a partial loop comparison. No bytes of either poller are proposed for placement.

[typed_gate.py](typed_gate.py) statically interprets decoded instructions through the repository x86 model. It supplies synthetic spills and a warmed single-leaf tree with the five initializer values, verifies each returned key pointer and the terminal null, then independently checks the 64 nonmember flag combinations. SIMD compares the first 16 bytes and the final four bytes. The low four equality lanes each gate two positions. The model visits 116 sites per poller including 49 iterator sites. It composes mode, tag, membership and flag outcomes for 807 inputs × 2 modes × 4 tags × 64 flag settings. The inputs include five exact keys, every single-bit mutation and all-zero/all-one addresses. The resulting 51,648-byte bitmap for each copy matches the Rust run. This is 413,184 composed cases per copy. It is conditional on reaching the relevant block, excludes earlier errors including the separate tag-zero path and does not execute node code natively. Cold initialization, concurrent calls, multiple tree levels and arbitrary invalid niches remain outside the matrix.

## New complete Rust cleanup comparisons

The two startup bodies also construct user-role, vault-summary and outcome-metadata caches. Both label triples resolve to lines 822, 823 and 827 of the info handler and constructors `0x25055d0`, `0x2504af0`, `0x25034f0`. Their three memcpy lengths are 0x6f8, 0x6d0 and 0x6c0. The driver base is poller +0xcd0. Its state +0x709 is poller +0x13d9. The two nested state bytes +0x728 and +0xdf8 correspond to +0x13f8 and +0x1ac8. The vault record at driver +0x710 is poller +0x13e0. In the independent long-lived Arc allocation the same cache begins at +0x708. See [the prior writer analysis](../RE-012-node115-vault-summaries-cache-writers/README.md) for the distinction.

The normal and unwind poller sites set the driver state to 1 and 2 respectively before calling its destructor. Both are inert cases. The enclosing drop at `0x2aab8c0` / `0x2c939d0` calls it on the same base in outer state 3. Inside the driver, state zero releases the unstarted handle at +0x700. States 3 and 4 test their respective boxed wait before releasing the remaining caches and handle. The driver and the Arc drop each call the vault destructor twice across normal and exceptional paths, as does the poller.

[cache.rs](cache.rs) uses a genuine two-await Rust future with tuple temporaries. Compile-time assertions check the modeled vault offsets and cache sizes. The lock header is modeled by Mutex. Opaque calls preserve unwinding boundaries. The 48-byte table bucket, auxiliary objects, hasher, handle identity and foreign ABI models are layout hypotheses. No foreign definition is linked or run. MIT layout inputs at the pinned revision are [vault vector](../RE-001-i3929-vault-vector-cleanup/probe.rs), [LRU record](../RE-001-node115-lru-record-drop/src/main.rs) and [outer flag release](../RE-001-i3929-paired-flag-unwind/probe.rs).

| Rust drop glue | #115 start | Raw equal | Fixed equal | Actual fields |
|---|---|---:|---:|---:|
| Vault | `0x2a9d3c0` | 274 / 336 | 272 / 272 | 16 |
| Vault | `0x2c8a8e0` | 275 / 336 | 272 / 272 | 16 |
| Driver | `0x2aa9de0` | 444 / 508 | 444 / 444 | 16 |
| Driver | `0x2c92630` | 444 / 508 | 444 / 444 | 16 |

[Compiler fields](cache-objects.json), [unplaced bytes](cleanup.hex) and [comparison and destination records](cleanup.json) cover two distinct complete compiler functions. Two clean builds reproduce all 844 bytes. The four complete target FDEs total 1,688 bytes. Only the 64 four-byte PLT32 or GOTPCREL fields are treated separately, with site, slot and destination checks. Every other byte agrees. Direct helpers land at FDE starts except the verified PLT stub for `_Unwind_Resume`. The driver calls the corresponding Vault definition in each copy. Its user-cache, auxiliary, table and unwind dependencies retain their individual addresses. This is dependency-level Rust core drop glue. There is no first-party action-wire body credit, linked-image claim, unwind metadata match or registration in this packet.

Changing tuple lifetimes to separate locals merges cleanup and gives 488 bytes. Leaving the cold-callsite threshold at the compiler default gives 442 bytes. Both control builds retain the 336-byte Vault body. Further controls check the adjacent static, resume slots, swapped source locations, cache call graph, a missing fifth key, SIMD comparison corruption, mismatched literals and destinations, shifted fields and altered fixed bytes.

## Reproduce from the repository root

Use Linux x86-64, the authenticated artifact, rustc 1.95.0, Python 3.12, capstone 5.0.7, pyelftools 0.32, numpy 2.3.5, pytest 8.4.1 and binutils. No Cargo dependencies are required. The [gate build](build.sh) and [cache build](build-cache.sh) contain the exact compiler flags. [Offline output](offline.log) includes both rebuilds and a temporary candidate-only coverage check. Default replay uses the frozen inventory rows and makes no query to a changing registry. Add `--pin` to re-extract them where the named Git object exists.

```sh
P=research/work-items/RE-005-i3912-helper-startup-gate
export OPENBLAS_NUM_THREADS=1
python3 -B "$P/verify.py"
python3 -B -m pytest -q -p no:cacheprovider tests/test_action_wire_helper_startup_gate_115.py
mkdir -p work
D=$(mktemp -d work/cache-gate.XXXXXXXX)
for pass in first second
do
    bash "$P/build.sh" "$D/gate-$pass"
    python3 -B "$P/gate_objects.py" "$D/gate-$pass"
    bash "$P/build-cache.sh" "$D/cache-$pass" controls
    python3 -B "$P/verify.py" --objects "$D/cache-$pass"
done
(cd "$P" && sha256sum --check MANIFEST.sha256)
```

The full runtime and action-wire gates remain open. A follow-up can independently identify the `[rax]` callback at guard index 189 and test the ready and exceptional continuations of the two startup children.
