# RE-007 #3920 · filtered registry keys · Linux x86-64 #115

Worker new23-dex-registry-607. Tested on 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db plus the example and this packet. The log pins the new Rust file. Target artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Evidence

Change types: non-ui

Proof of change: Two candidates for dex-registry registration. The current byte catalogue covers the all-key collectors but leaves these filtered bodies open. The seed catalogue has no inferred reference seeds. RE-007-i3916-dex-registry-l1map-keys listed these as related. RE-010-node115-account-preparation already described the first predicate. New here are compiled Rust correspondence for both entire FDEs, the second copy's paired callers and independent call-field checks.

| Half-open FDE | bytes | raw equal | equal outside RELA | peer-predicted fields |
|---|---:|---:|---:|---:|
| 0x22b2120..0x22b244d | 813 | 788 | 785/785 | 7/7 |
| 0x5aca0f0..0x5aca41d | 813 | 789 | 785/785 | 7/7 |

Observed in the RE-001-node115-fde-component-ownership table, callers 0x2a84e60, 0x5582180 and 0x5585290 have both assets and dex-registry labels. Their direct calls pair each filtered collector with the corresponding registered all-key collector in address order. This supports a shared interface, without proving exclusive ownership or that both calls execute on every path.

At 0x22b21bd and 0x22b2331 the comparison uses a qword at value +0x48. The inline ring advances by 0xb8 and compares row +0x50 at 0x22b2202 and 0x22b2368. Nonzero selects the key for the initial allocation or subsequent append. The other copy has the same tests. The log includes the call sites, comparison instructions, body hashes, raw differences, compiled hex and actual ELF RELA entries.

Inference and implementation: src/node115-dex-registry-l1map-keys/b/examples/filtered.rs uses the existing library's L1Map and Value176, a direct deque/tree iterator and the binary package's pinned tikv-jemallocator. No dependency changes. keys.rs implements the unfiltered case, l1map.rs wraps iterators, and lib.rs supplies allocation build context via exercise_all. The existing main and all hash-bound files remain untouched. The example keeps that context and independently instantiates filter then map. Preliminary filter_map and filter then map over the existing Rows wrapper gave 813 bytes but differed outside relocations near the exhausted slice, including offset 130. Moving the row projection into Entries::next removed that difference. The example is a reconstruction harness. The meaning of word nine, original type, exact source spelling and full account processing remain open.

Comparison: verify.py checks indexed start and range against raw .eh_frame PC-relative records, full decode and local branch boundaries for collectors, then compares symbol bytes. Only the four bytes at each actual PLT32 (4) or GOTPCREL (9) are excluded from the initial equality test. Each must end a call with addend -4. Separate 757-byte all-key symbols match 725/725 outside fields for each peer. Their ELF symbol roles and decoded node calls supply destinations before the filtered comparison. For every filtered displacement the verifier independently checks destination + addend minus field VA. It reads GOT RELATIVE addends and hashes direct iterator/reserve FDEs. The tree and reserve helpers have existing raw-equal 551 and 142 byte catalogue entries per copy. Different Rust monomorphization contexts are associated by helper role. This proves placement consistency, without proving a fresh link, helper source identity, LSDA equality, full CFG reachability or whole-node equivalence. No operands are transplanted. No gates or registries changed.

Test results: From repository root with work/index/node-115-fde.tsv present, run

    p=research/work-items/RE-007-node115-new23-dex-registry-607-proof
    python3 "$p/verify.py" >work/607-replay.log && cmp "$p/offline.log" work/607-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -m unittest tests.test_dex_registry_l1map_keys_115

Runtime logs: offline.log records locked offline build and test commands, rustc 1.95.0, two jobs, ThinLTO, four CGUs and the comparison results. Tests cover empty/all rejected, wrapped ring with high-bit words and growth past four, and ordered multi-level tree with delayed first hit. Per copy, changing +0x48 to +0x40 and corrupting the first call displacement in memory must fail separate checks. Three existing Python tests passed. No captured execution.

make doctor passed. make verify failed independently on the packet digest for ../../../src/exchange/src/perp_trade_limits.rs on the tested base. An earlier checkout reported src/node115-frame-stream/src/lib.rs. Neither file was changed. Full suite and hosted checks are outside this isolated submission.
