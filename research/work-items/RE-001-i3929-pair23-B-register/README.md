# RE-001-i3929-pair23-B-register · Where do the node #115 acceptance records disagree?

Issue #3929 covers all 23 node components. This packet checks the 92 gate flags, their selected inventory and behavior evidence, discrepant comparison IDs, and the 11 delivery requirements. It requests **no gate change**.

The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The source baseline is `979e2fa219541d989738686f494d3d5c00d0d557`. Its committed catalogue was generated at `35d79be11c0ab48534c2b91e1b51b400786cb433`. The working checkout advanced to `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` during replay. The catalogue, progress, text registry and shards, selected inventories and verifier scripts, x86 interpreter, owner table and cited integrated-node files showed no diff from the baseline. The later byte_progress.py changed its registry loader. The audit calls the unchanged compare function directly.

## Reproduce

Use the repository root with the two cited source revisions available locally. The audit streams the pinned compact catalogue and reads one registry shard at a time. The FDE TSV is the existing output of `make fde-index`. All addresses below are original ELF VAs unless explicitly marked as offsets. The recorded environment was Darwin 25.6.0 arm64, Python 3.12.14, Capstone 5.0.7, pyelftools 0.33. No captured binary was launched. The Python interpreter in tools/x86_115.py handles bounded instruction semantics with mocked external calls.

```sh
p=research/work-items/RE-001-i3929-pair23-B-register
export PYTHONDONTWRITEBYTECODE=1 CARGO_BUILD_JOBS=1
python3 -Bu "$p/audit.py"
python3 -B "$p/replay.py"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The first run used `audit.py --write` inside this packet only. The second run compared every generated output byte for byte. [audit.log](audit.log) records both runs' identical output. [replay.log](replay.log) includes each command and exit code for 35 pinned scripts and 11 additional self-tests. [verifiers.sha256](verifiers.sha256) pins the actual executable Python inputs. Check the logs against their stated revisions. These are static evidence checks, with no new Rust build or additional registered coverage.

## Evidence

### Six competing claims in the recorded denominators

All 23,819 selected inventory rows agree with complete indexed FDE ranges. [coverage.json](coverage.json) identifies each input, its digest, the recorded flags, scoped counts and comparison classes. For each non-null denominator the analysis uses that component's published function set, filtering open and library rows where applicable. Serialization and vaults use their explicit owners, constants excludes dependency rows, dex-registry uses the two registry decisions, and info-api includes owned, callee-only and reviewed vtable rows. For the other nine components it uses the mapped inventories only. These broader lists include library code or inliners and do not supply reviewed denominators.

[shared.tsv](shared.tsv) records 998 extents claimed by multiple lists. Only the six below are shared by two lists with a recorded denominator. [differences.tsv](differences.tsv) identifies every symmetric difference from the catalogue's first-party rows, including unequal extents as separate candidates.

| Target | Lists | Catalogue or observed evidence |
| --- | --- | --- |
| 0x232dff0 | evm, evm-rpc | No window. RPC store source and caller identified below. |
| 0x2754580 | abci, staking | staking, node115-fp-i3908-p02g-2754580 |
| 0x2867660 | bridge, vaults | vaults, serde-family-b-2867660 |
| 0x2d3dd50 | action-wire, node-runtime | action-wire, node115-signed-action-json-2d3dd50 |
| 0x4215940 | abci, action-wire | No window. Trigger-order serialization identified below. |
| 0x4497bc0 | abci, action-wire | action-wire, node115-i3912-ordertype-rmp-4497bc0 |

[xref.txt](xref.txt) retains the target bytes and full linear disassembly of five frames and the validated xrefs. At 0x4497c65 the parent loads the seven bytes of `trigger`, calls the string helper and at 0x4497c88 calls 0x4215940. That 644-byte frame references `isMarket`, `triggerPx`, `tpsl`, `sl` and `tp` with lengths 8, 9, 4, 2 and 2. The caller also references `limit` and `tif`. This favors action-wire ownership of both frames. Both inventory chains for 0x4215940 cite the same caller, so they do not independently support two owners.

At 0x2a0bdc8 the caller invokes 0x232dff0. The latter loads the 19 bytes of `system_txs_by_block` at 0x232e2fd and calls 0x16ef450 at 0x232e5e3. The relocated Location pointers in the caller and callee both lead to `evm_rpc/src/evm_store.rs`, at lines 342 and 627 respectively. The exact R_X86_64_RELATIVE entries are at file offsets 0x684c0 and 0x4d1a8. This favors evm-rpc ownership of the projection. The system transaction literal alone cannot separate EVM state from its RPC consumer. Both conclusions are inferences for owner review. Neither uncovered frame receives comparison credit.

### Constants identity scope

The [constants denominator](../RE-015-node115-constants-denominator/README.md) has 44 first-party frames, all present, 38 raw and six normalized. There is also a seventh normalized frame, the 643-byte `node115-alt-action-deserialize-268fe60`. The [decoder review](../RE-001-node115-chain-decoder-owners/README.md) identifies its Chain variant table through the specialized seed. The older ownership ledger still labels it as an action-wire lead.

The new check follows the dispatch itself. The source body and target agree on 587 bytes. The other 56 are 14 four-byte fields, enumerated in [chain.json](chain.json) and the referenced source record. Field +22 reaches 0x1fa8df0. Field +34 selects the table at 0x5f29ac. Its five signed entries lead to offsets 47, 300, 147, 225 and 125 relative to 0x268fe60, exactly as in source record 1311. When the byte at rsp+0x78 is 0x16 the first four paths write the word 0x0009, 0x0109, 0x0209 or 0x0309 to the destination. The fifth path copies 32 bytes starting at r14+8. The other call fields reach 0x21d8eb0 and 0x21df0a0 four times each, and four data fields reach 0x6427908. These destination observations leave helper equivalence and the referenced data object open. The 48-byte FDE at 0xd3f080 has no LSDA. Its source unwind match remains to be demonstrated.

The replay rejected a changed jump-table bit with an unchanged function, caught a changed tag outside every mask and verified that unmasked code comparison differs. The existing 314-vector constants verifier covers selected entry points, including two now assigned outside constants. That verifier does not exercise this newly counted frame. The retained crate records reproduce 40 paired CGU frames, 3,984 data bytes, 19 equal LSDAs and 44 CFA matches after allowing the documented trailing nop difference at 0x1774dd0. These checks do not establish integrated constants identity.

## Implementation and comparison

The audit validated all 135,313 indexed starts, lengths and CIE backlinks against .eh_frame, and hashed each catalogue target extent against its section. FDEs are unwind ranges and do not independently establish function ownership or CFG completeness.

| Catalogue at 35d79be11c | Count | Target bytes | Result |
| --- | ---: | ---: | --- |
| Aligned text | 129,811 | 71,365,075 | 70,267 raw windows, 59,441 normalized only, 103 with residuals |
| Unequal extents | 57 | 166,323 | Source 162,665 B. No shared offset, mask or coverage credit. |
| Aligned windows with residuals, subset of text | 103 | 76,004 | 65,510 raw-equal B and 3,858 differing bytes outside masks |
| File-backed data | 19,489 | 6,805,477 | Raw-equal in the catalogue, 22,768 recorded relocation bytes |
| Whole file | 105,896,032 bytes | 78,170,552 compared | 75,172,925 raw-equal, 27,725,480 uncompared |

[candidates.jsonl](candidates.jsonl) replays both complete source and target digests and the available masks for all 57 unequal, 103 residual and 45 first-party constants candidates. It preserves both sides of mismatching bytes at every reported offset, exact mask references, source paths, target FDE hashes and LSDA presence. Each direct external edge gives instruction offset, target, mnemonic and whether the destination starts an indexed FDE. Indirect branches retain their operands. Linear disassembly consumed all 205 ranges. This does not imply that every instruction is reachable or that indirect callees, unwind semantics or source call targets agree. The residual control replaces one differing byte in memory and checks that its offset disappears from the list. No fixture is changed.

[changed.tsv](changed.tsv) compares the catalogue and baseline registry by start and ID. Of the 103 catalogue residuals, 18 already have replacements at identical bounds. The historical rows are recovered from the generating commit to preserve their failing comparisons. The replacements and 85 additional starts (76,328 bytes) all qualify after masking. These changes do not update the generated catalogue. This check does not detect a replacement retaining its ID and start outside the selected set, or remeasure newer data shards.

The section partition includes 12,354,861 unmeasured .text bytes, all 7,803,772 bytes of .eh_frame, 2,900,276 bytes of .gcc_except_table and 3,079 bytes outside file-backed sections. 2,266,916 zero-fill bytes are separate. The dated RE-001 ownership ledger gives 665 unknown, 4,442 lead and 356 proved FDEs without a catalogue start. Seven more unknowns have only unequal extents. Its classifications are historical leads. Missing starts do not rule out overlapping windows.

## Results and limitations

The register records 70/92 true flags. All 693 evidence references exist. Fourteen denominators are recorded. Action-dispatch, assets, consensus, exchange, foundation, l1-shared, orderbook, risk and storage still need reviewed denominators. All 46 selected verifier commands passed. No selected script was missing. No reviewed argument was established that these particular behavior vectors span all component entry points. For example the vaults replay reaches only 535 of 1,130 reachable instructions in distribute. No same-revision full-scope behavior or whole-program identity claim follows.

The [earlier release scorecard](../RE-002-i3929-release-component-lockfile-and-gates-scorecard/README.md) references multiple revisions. The table below identifies what can be checked here and what remains missing on one integrated commit.

| Area | Evidence boundary |
| --- | --- |
| 1. First-party | 22 open identity flags and the inventory discrepancies above |
| 2. Private forks and unassigned code | Unknown and disputed ranges remain. No private-fork closure. |
| 3. Dependencies and system libraries | src/hl-node/Cargo.lock has 416 packages and no source fields. memchr 2.8.2 and serde_json 1.0.152 are now resolved. A lockfile cannot certify target linkage or system libraries. |
| 4. Data and executable | Section gaps above, plus unverified helper identities and normalization at link time |
| 5. Source and licenses | Prior approval on other revisions. A complete bill of materials for this release is unverified here. |
| 6. Integrated executable | Prior offline evidence only. No fresh Linux release build or linked whole-ELF match in this audit. |
| 7. Docker | src/hl-node/Dockerfile specifies a direct entrypoint, user, data volume and health probe. No image was built or run here. |
| 8. Network | src/hl-node/README.md explicitly limits live sync. No authorized interoperability run. |
| 9. Synchronization | Local checkpoint evidence does not bind a target checkpoint, subsequent blocks, independent state root and restart to this revision. |
| 10. APIs and operations | Local state and loopback checks leave synchronized responses and operational acceptance open. |
| 11. Supervisor | Direct startup is documented and configured. The optional supervisor has no demonstrated blocker here. |

The next bounded review is to assign the six conflicting rows once, add a scoped vector and independent unwind comparison for 0x268fe60, and rerun the affected denominators at the release revision. No new Rust, gate, lockfile or registry change is proposed in this packet.
