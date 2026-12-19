# RE-011: the L1 `Action` each node #115 CoreWriter action becomes, as #115 serializes it

- Component ID: `evm` (issue #3918; follows `RE-011-i3918-corewriter-parser-emulation`, whose next question was
  the layout of the pushed 0x128-byte element and the link from its tag byte to the L1 action enum).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Source commit / reference commit: repository `origin/main` at submission; no reference source is copied.
- Claim status: observation (interpreted outputs of the target's own parser and `Action` writer, cited
  instructions) plus inference (Rust type names come from the writer's strings, as in
  `RE-010-action-serialize-tag-dispatch-115`; the meaning of each field beyond its serialized name is not claimed).
- Scope included: the parser `0x38bf120` with everything round 1 runs as real code, its common join
  `0x38c0055..0x38c02c1` (`Action` built at `rsp+0x268`, copied with `mov edx, 0xf0` + `memcpy` at `0x38c0267`),
  and the indented-JSON `Action` writer `0x36aef70` (form B of `RE-010-action-serialize-tag-dispatch-115`) with
  every per-variant writer it reaches for the 16 variants below, run as real code on the pushed element.
- Scope excluded: the round-1 stubs (allocator, `memcpy`/`memset`, `Bytes` drop, the three user-address checks,
  `std_detect`); what the node later does with the element (execution of the action); the other five `Action`
  writer copies (MessagePack and compact backends); any byte identity of `0x38bf120` or `0x36aef70`.
  No byte window is added and no gate changes. The binary is never executed.

## Reproduce

```sh
python3 tools/artifacts.py verify
(cd research/work-items/RE-011-i3918-corewriter-action-json && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-i3918-corewriter-action-json/emulate.py     # ~15 s; compares with cases.tsv
(cd src/evm && cargo +1.95.0 test --offline --locked --test core_writer_action_json_115)
```

`emulate.py --write` regenerates `cases.tsv`. Without it the script fails if a fresh interpretation differs from
the table, a case is not pushed, the pushed element does not carry the user at `+0xf0` and the `r8` 32 bytes at
`+0x104`, the JSON `type` differs from the wire name that `RE-010-action-serialize-tag-dispatch-115/variants.tsv`
gives for the tag word, or a mutation control is not detected. It reuses the round-1 harness (`run_case`) by
path, unchanged. `offline.log` holds the commands and their output.

The writer is called as `0x36aef70(rdi = &element, rsi = &Serializer)` with a
`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>` whose fields were read from the writer's callees:
writer `+0x00` (`0x44b1018`), indent slice `+0x08/+0x10`, `current_indent` `+0x18` (`0x471baa0`), `has_value`
`+0x20` (`0x471bab8`, `0x44b1051`); `Vec<u8>` is `{cap, ptr, len}` (`0x44b101b..0x44b103d`). All 146 calls return
`rax = 0` (`Ok`). Normalization: the indented output is parsed and re-emitted compactly (Python `json`,
`ensure_ascii=False`, key order kept); only whitespace is removed.

## Evidence

Element layout (observed): the join stores the `Action` at `rsp+0x268` (tag word from `[rsp+0x10]` at `0x38c010c`,
then fixed register slots up to `+0x61`), copies `0xf0` bytes to the element (`0x38c0267`), the 20-byte user at
`+0xf0` (`0x38c027d`/`0x38c028c`) and the 32 bytes at `[r8]` to `+0x104` (`0x38c029b..0x38c02ad`). So the pushed
element is `(Action /* 0xf0 bytes */, user /* 20 */, [u8; 32])`, 0x124 bytes padded to 0x128. Bytes of the `0xf0`
that a variant does not use keep stack leftovers; they are not part of the value.

The first word of the element is the `Action` niche tag `0x86 + index` of `RE-010-action-serialize-tag-dispatch-115`
(the arm's `mov eax, imm32`, e.g. `0x38bfab4: b8 b2 00 00 00` for action 2). Action id to variant:

| id | tag | variant (`type`) | JSON fields from the words, in #115 key order |
| --- | --- | --- | --- |
| 1 | 0x94 | Order (`order`) | `orders:[{a: w0, b: w1, p: w2/1e8, s: w3/1e8, r: w4, t:{limit:{tif: w5 1 Alo/2 Gtc/3 Ioc}}, c: w6}]`, `grouping:"na"`; `c` is omitted when w6 = 0 |
| 2 | 0xb2 | VaultTransfer (`vaultTransfer`) | `vaultAddress` w0, `isDeposit` w1, `usd` w2 |
| 3 | 0xa8 | TokenDelegate (`tokenDelegate`) | `signatureChainId:"0x0"`, `hyperliquidChain`, `validator` w0, `wei` w1, `isUndelegate` w2, `nonce:0` |
| 4 / 5 | 0xc4 / 0xc3 | CDeposit / CWithdraw (`cDeposit` / `cWithdraw`) | `signatureChainId:"0x0"`, `hyperliquidChain`, `wei` w0, `nonce:0` |
| 6 | 0xbf | SystemSpotSend (`SystemSpotSendAction`) | `destination` w0, `token` w1, `wei` w2 |
| 7 | 0xc1 | SystemUsdClassTransfer (`SystemUsdClassTransferAction`) | `ntl` w0, `toPerp` w1 |
| 8 | 0xc9 | FinalizeEvmContract (`finalizeEvmContract`) | `token` w0, `input`: w1 = 1 `{create:{nonce: w2}}`, 2 `"firstStorageSlot"`, 3 `"customStorageSlot"` |
| 9 | 0x87 | ApproveAgent3 (`approveAgent`) | `signatureChainId:"0x0"`, `hyperliquidChain`, `agentAddress`, `agentName` (null when empty), `nonce:0` |
| 10 | 0x89 | Cancel (`cancel`) | `cancels:[{a: w0, o: w1}]` |
| 11 | 0x8a | CancelByCloid (`cancelByCloid`) | `cancels:[{asset: w0, cloid: w1}]` (zero cloid is printed, not omitted) |
| 12 | 0xcc | SystemApproveBuilderFee (`SystemApproveBuilderFeeAction`) | `maxFeeRate` w0, `builder` w1 |
| 13 | 0xcd | SystemSendAsset (`SystemSendAssetAction`) | `destination` w0, `fromSubAccount` w1, `sourceDexOrSpot` w2, `destinationDexOrSpot` w3 (null when `0xffffffff`; `0xfffffffe` is printed), `token` w4, `wei` w5 |
| 15 | 0xbe | SystemBole (`SystemBoleAction`) | `operation` w0 0 supply/1 withdraw/2 borrow/3 repay, `token` w1, `wei` w2 (null when 0) |
| 16 | 0xd3 | UserSetAbstraction (`userSetAbstraction`) | `signatureChainId:"0x0"`, `hyperliquidChain`, `user` w0, `abstraction` w1 1 `i`/2 `u`/3 `p`, `nonce:0` |
| 17 | 0xd5 | UserOutcome (`userOutcome`) | kind 0 `splitOutcome{outcome: w2, amount}`, 1 `mergeOutcome{outcome: w2, amount}`, 2 `mergeQuestion{question: w1, amount}`, 3 `negateOutcome{question: w1, outcome: w2, amount}`; amount w3/1e5, null when 0 |

Number forms: action 1 `p`/`s` print `w/10^8` with the fraction's trailing zeros removed and no point when it is
zero (`10` -> `"0.0000001"`, `150000000` -> `"1.5"`, `0x0ccccccccccccccb` -> `"9223372036.85477579"`). Action 17
amounts print `w/10^5` with all five fraction digits unless the fraction is zero (`250000` -> `"2.50000"`,
`100000` -> `"1"`, `2^63` -> `"92233720368547.75808"`). Other integers print as JSON numbers up to `2^64-1`;
cloids as `0x` + 32 lowercase hex digits; addresses as `0x` + 40 lowercase hex digits.

`hyperliquidChain` is the context byte `[ctx+0x58]` (`0x38bf44f: movzx r14d, byte [r14+0x58]`, stored at
`0x38c016d` into `Action+0x4c`): 0 `Local`, 1 `Sandbox`, 2 `Testnet`, 3 `Mainnet` (byte 4 makes the writer read
outside the image, i.e. not a valid value). `signatureChainId` and `nonce` are always zero for CoreWriter-built
user-signed actions (the arms zero those registers, e.g. `0x38bfcec..0x38bfd14`).

Cases (`cases.tsv`, 146 rows, all pushed): one base case per action, per-word sweeps including 0, small values,
`u32`/`u64`/`u128` maxima and the scaled bound, 12 action-17 cases, 6 action-9 names (empty, 4, 31 and 255
bytes, non-ASCII with quote/backslash/slash, control bytes `01 1f 7f`), and chains 1..3 for the five user-signed
actions plus five actions that do not print a chain.

Mutation controls (each patches one target byte; the listed JSON outputs must change):
`0x38bfab5` `0xb2 -> 0xb3` (action 2 tag immediate; the writer then reads the payload as another variant and
leaves the image), `0x38bf453` `0x58 -> 0x59` (chain byte displacement; Mainnet and Sandbox cases print another
chain), `0x38bf690` `4 -> 3` (`cmp ecx, 4` at `0x38bf68e`; operation 3 `repay` refused). All three are detected.

## Implementation and comparison

`src/evm/src/core_writer_action.rs` (new, MIT, independently written) adds `HyperliquidChain`,
`core_writer_action_variant` (id -> tag word, Rust variant, `type`) and `core_writer_action_json(raw, chain)`,
which applies the existing frame, payload and value rules of `evm::system` and renders the compact JSON.
`src/evm/tests/core_writer_action_json_115.rs` requires all 146 rows to match exactly (string equality), the tag
word and variant per row, all 16 active ids covered, and refusal for ids 0/14/18 and action 15 operation 4.
Two model mutations were checked to fail the test (no trailing-zero trim for `p`/`s`; `null` sentinel
`0xfffffffe` instead of `0xffffffff`); see `offline.log`.

## Results and limitations

- 146 of 146 interpreted cases pushed and serialized; 146 of 146 equal to the Rust model; 16 of 16 active ids
  linked to an `Action` variant whose wire name equals the JSON `type`; 3 of 3 mutation controls detected.
- Not established: how the element is consumed (user-address checks, execution of the built action), field
  values the writer does not print (bytes of the `0xf0` the variant does not use), the `0x38bf120`/`0x36aef70`
  byte identity, and the MessagePack form of these actions (another writer copy).
- No gate change is requested.

Next question: follow the pushed `Vec` (output `+0x18`) to its consumer and establish what happens to the
`(Action, user, [u8; 32])` triples, starting from the callers of `0x38bf120`.
