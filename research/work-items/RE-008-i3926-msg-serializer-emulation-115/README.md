# RE-008 · #3926 · Offline `#115` Emulation & Rust Reconstruction of Consensus `Error` Serializer `0x5a758f0`

- Component ID: `consensus` (acceptance issue `#3926`), task `RE-008`.
- Target release and full SHA-256: Linux x86-64 node `#115` (`artifacts/node/115/hl-node`),
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: `7fc43b933f9f4a71e389f6d057558af1a8da10b5`.
- Claim status: **observations** from static ELF inspection and offline x86-64 interpretation of
  `#115` bytes via `tools/x86_115.py` (the captured binary is never executed); Rust type/module
  names not directly embedded in `.rodata` are **inferences** marked explicitly below.
- Scope included and excluded:
  - **Included**: `0x5a758f0..0x5a77000` (`5,904 B`, `1,124` linearly decoded x86-64 instructions),
    its 46-entry jump table at `0x9397f8`, all `27` natively executed callee FDEs (plus native
    `drop_in_place::<SerializeStructVariant>` at `0x5a517f0` on the error-propagation path, `28`
    executed FDEs total), and `35` verified `.eh_frame` FDEs across the entire call graph; full
    pure-Rust reconstruction in `src/node115-consensus/src/error_serialize.rs` cross-checked
    byte-for-byte against all `65` emulated vectors in
    `src/node115-consensus/tests/msg_serializer_emulation_115.rs`.
  - **Excluded**: `_Unwind_Resume@plt` (`0x63f0a50`, PLT unwind stub with no `.eh_frame` FDE, not
    reached on non-unwinding paths), the internals of `indexmap`/`hashbrown` bucket insertion and
    hashing (`0x4ef0f40`, `0x5c5e3b0`, `0x5c59840`, `0x5c5a3f0`), jemalloc/libc allocator/copy
    primitives (`_rjem_malloc`, `_rjem_sdallocx`, `memcpy`), `handle_alloc_error`, and the
    `thread::local::LocalKey` panic handler, which are replaced by audited runtime/container hooks.

## True Identity of `0x5a758f0` (Correction to `#3926` Shorthand)

Issue `#3926` ("Remaining work") informally refers to `0x5a758f0` (`5,904 B`) as "`Msg` serializer
`0x5a758f0`". Direct disassembly and offline emulation of `#115` prove that `0x5a758f0..0x5a77000`
is **`<consensus::Error as serde::Serialize>::serialize::<serde_json::value::ser::Serializer>`**
(vendored `serde_json` at `z_vendor/serde_json/src/value/ser.rs` with `preserve_order` /
`IndexMap<String, Value>`), **not** a MessagePack encoder and **not** the consensus `Msg` enum:

1. Every `Serializer::serialize_newtype_variant` call passes the enum name literal `"Error"` at
   `.rodata` `0x93a108` (`len = 5`).
2. The jump table at `0x9397f8` contains exactly `46` signed `i32` relative offsets (`tags 0..=45`)
   landing inside `0x5a758f0..0x5a77000`; entry `46` resolves to `0x5a772da`, outside the FDE.
3. The `46` arms partition cleanly into:
   - **20 unit variants** producing `serde_json::Value::String(variant_name)` (tag
     `0x8000000000000003`);
   - **13 newtype variants** calling `7` monomorphizations of
     `Serializer::serialize_newtype_variant` (`0x51041f0`, `0x5104c10`, `0x51051b0`, `0x5105500`,
     `0x5105bd0`, `0x51064f0`, `0x5106740`), producing single-key JSON objects
     `{variant_name: payload}`;
   - **13 struct variants** calling `8` monomorphizations of
     `SerializeStructVariant::serialize_field` (`0x4feaa00`, `0x4feade0`, `0x4feafc0`, `0x4feb340`,
     `0x4feb500`, `0x4feb630`, `0x4feb760`, `0x4feb940`) followed by
     `SerializeStructVariant::end` (`0x5c55230`), producing `{variant_name: {field1: v1, ...}}` in
     exact field insertion order.

## Binary-Grounded Refinements to Earlier Layout Inferences (`RE-012`)

Comparing `0x5a758f0` directly against `RE-012-node115-gossip-error-ownership/error.rs` resolves
two concrete wire/type discrepancies and two memory-vs-JSON field orderings:

1. **Tag `12` (`BlockTcQcRound`) is a struct variant, not a tuple variant**:
   `0x5a75f4e` constructs a `SerializeStructVariant` with variant `"BlockTcQcRound"`, emits field
   `"qc_round"` (`0x459b78`, `len = 8`) via `0x4feb500` from `[rsi + 0x08]`, and finishes via
   `0x5c55230`, producing `{"BlockTcQcRound":{"qc_round":<u64>}}` rather than
   `{"BlockTcQcRound":<u64>}`.
2. **Tag `34` (`ValidatorIPMismatch`) wraps `node_ip` and `expected_ip` in `NodeIp::Ip(Ipv4Addr)`**:
   - `node_ip` at `[rsi + 0x15]` (4 bytes) calls `0x4feb340`, which delegates to `0x51064f0` with
     variant literal `"Ip"` (`0x93a200`, `len = 2`), producing `{"Ip":"a.b.c.d"}`.
   - `expected_ip` at `[rsi + 0x19]` (1-byte tag + 4 bytes at `+0x1a`) calls `0x4feb760`, which
     checks `cmpb $0x1, (%rcx)` at `0x4feb7d6`: tag `1` emits `{"Ip":"a.b.c.d"}`; otherwise it
     emits `Value::Null` (`null`).
   - By contrast, tag `33` (`NodeMsgDeserialize`) passes the bare 4-byte `Ipv4Addr` at
     `[rsi + 0x01]` directly to `0x51064f0`, emitting `{"NodeMsgDeserialize":"a.b.c.d"}`.
3. **Memory-layout vs JSON serialization order**:
   - **Tag `38` (`TxUnexpectedBroadcaster`)**: in `#115` memory `broadcaster` (`[u8; 20]`) sits at
     `+0x01` and `tx_hash` (`[u8; 32]`) at `+0x15`, but `0x5a76ad6` serializes `tx_hash` first
     (`0x5a76b1b: lea 0x15(%r14), %rcx`) and `broadcaster` second.
   - **Tag `43` (`TxTooLarge`)**: in `#115` memory `n_bytes` (`u64`) sits at `+0x08` and `tx_hash`
     (`[u8; 32]`) at `+0x10`, but `0x5a759e3` serializes `tx_hash` first
     (`0x5a75a24: lea 0x10(%r14), %rcx`) and `n_bytes` second.
4. **Hex & IPv4 formatting**:
   - `impl_serde::serialize::serialize_raw` (`0x4e1c070`) sets `r8d = 0` (`0x4e1c08c: xor %r8d, %r8d`,
     `skip_leading_zeros = false`) before calling `to_hex` (`0x2eabb50`, `.rodata` `0x455d40`
     `"0123456789abcdef"`), so 32-byte hashes are always 66 chars (`0x` + 64 lowercase hex digits)
     and 20-byte addresses are always 42 chars (`0x` + 40 lowercase hex digits).
   - `<Ipv4Addr as Serialize>::serialize` (`0x50a2410`) splits octets at `<= 9` (`0x50a2478: cmp $0x9, %cl`)
     vs `>= 10` (`format_u8` at `0x50a3340`).

## Evidence & Reproduce

Tested with Python `3.14.6` and `rustc`/`cargo` `1.95.0` (100% offline vendored).

```sh
d=research/work-items/RE-008-i3926-msg-serializer-emulation-115
PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu "$d/verify.py" --check | diff -u "$d/offline.log" -
python3 -O "$d/verify.py" --check   # must exit non-zero (-O guard)
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-consensus/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-consensus/Cargo.toml --offline --locked --no-deps --all-targets
cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

- Runtime log: [offline.log](offline.log) (reproduces with empty `diff -u`).
- Vectors: [vectors.jsonl](vectors.jsonl) (`65` vectors covering all `46/46` tags `0..=45`, `27/27`
  executed serializer FDEs, `9/9` audited `fs:` TLS seed forms, `26,897` live x86-64 instructions,
  SHA-256 `7c917e70d4088fd3c904c75409ca3db2673e4c4fcdaadf3fd7b6c4efc476cecf`).
- Error / OOM / TLS paths (`verify.py`):
  1. Field error short-circuit on tag `0` (`Hardfork`): failing 1st field (`"hardfork"`) skips
     `"expected"`, executes native `drop_in_place::<SerializeStructVariant>` (`0x5a517f0`), and
     returns `Result::Err` niche tag `0x8000000000000005` with the propagated `Box<ErrorImpl>`.
  2. Unit-variant OOM on tag `1` (`SignableContentVerifySignature`, `len = 30`): null `_rjem_malloc`
     triggers `handle_alloc_error(align=1, size=30)` via GOT slot `0x64df498 -> 0x141e264`.
  3. Null TLS `RandomState` pointer on tag `0`: `0x5c55420` returning `0` triggers the
     `thread::local::LocalKey` panic slot `0x64e09a8 -> 0x5c9d1c0` with `Location` `0x64c2540`
     (`library/std/src/thread/local.rs:479:25`).

## Verified `.eh_frame` FDE Inventory (`35` Exact Extents)

| Group | Count | Exact Half-Open `.eh_frame` FDEs |
| --- | --- | --- |
| Primary serializer | 1 | `0x5a758f0..0x5a77000` (`5,904 B`, `1,124` insns) |
| `SerializeStructVariant::serialize_field` (executed) | 8 | `0x4feaa00..0x4feabe1` (`H256`), `0x4feade0..0x4feafb5` (`H160`), `0x4feafc0..0x4feb15a` (`String`), `0x4feb340..0x4feb4fe` (`NodeIp`), `0x4feb500..0x4feb627` (`Round`), `0x4feb630..0x4feb757` (`usize`), `0x4feb760..0x4feb93d` (`Option<NodeIp>`), `0x4feb940..0x4febaea` (`Hardfork`) |
| `Serializer::serialize_newtype_variant` (executed) | 7 | `0x51041f0..0x510451c` (`H160`), `0x5104c10..0x5104f51` (`H256` tx), `0x51051b0..0x51054f1` (`H256` block), `0x5105500..0x510572b` (`usize`), `0x5105bd0..0x5105dfb` (`Round`), `0x51064f0..0x5106735` (`Ipv4Addr`), `0x5106740..0x51069d8` (`String`) |
| Formatting / nested struct / `end` / TLS (executed) | 11 | `0x4e1c070..0x4e1c13c` (`serialize_raw`), `0x2eabb50..0x2eabcde` (`to_hex`), `0x50a2410..0x50a2556` (`Ipv4Addr::serialize`), `0x50a3340..0x50a3462` (`format_u8`), `0x4d522c0..0x4d52422` (`Hardfork::serialize`), `0x5110f70..0x511112a` (`Hardfork.version`), `0x5113050..0x511320a` (`Hardfork.round`), `0x5c55a00..0x5c55ab0` (`SerializeMap::end`), `0x5c55230..0x5c55417` (`SerializeStructVariant::end`), `0x5c558a0..0x5c559f6` (`serialize_struct`), `0x5c55420..0x5c5545c` (TLS `RandomState` seed accessor) |
| Audited container / drop boundary FDEs | 8 | `0x5a517f0..0x5a518d2` (`drop_in_place::<SerializeStructVariant>`, executed natively on error path), `0x4ef0f40..0x4ef16e5`, `0x50f0750..0x50f08f1`, `0x5c5e3b0..0x5c5ea20`, `0x5c59840..0x5c599c6`, `0x5c5a3f0..0x5c5a535`, `0x5c55530..0x5c55751`, `0x5b4f6a0..0x5b4f774` |

### `fs:` Segment Override Handling (`FsMachine`)

Because `tools/x86_115.py` does not decode the `0x64` (`fs:`) prefix used by the `RandomState` TLS
seed reads inside `0x51041f0..0x5106740`, `0x5c55230`, `0x5c55420`, and `0x5c558a0` (and
`tools/x86_115.py` is outside this change's file boundary), `verify.py` subclasses
`x86_115.Machine` (`FsMachine`) to handle **only** the `9` exact audited `fs:` byte sequences
(`fs_cmp_r15_10_0`, `fs_movups_xmm0_r15`, `fs_movups_xmm2_r15`, `fs_inc_qword_r15`,
`fs_mov_rdi_r15`, `fs_mov_rsi_r15_8`, `fs_mov_r15_rax`, `fs_mov_rax_fs0`, `fs_cmp_rcx_10_0`),
halting on any other `0x64` byte sequence and verifying `9/9` op coverage on every run.

## Complete 46-Variant Table (`0x9397f8`)

| Tag | Arm VA | Variant | Kind | `#115` Payload Layout & JSON Emission Order |
| --- | --- | --- | --- | --- |
| 0 | `0x5a75915` | `Hardfork` | struct | `hardfork: Hardfork` (`+0x08`: `version`, `round`), `expected: Hardfork` (`+0x18`) |
| 1 | `0x5a76218` | `SignableContentVerifySignature` | unit | `"SignableContentVerifySignature"` |
| 2 | `0x5a760a4` | `VerifyQcSignature` | unit | `"VerifyQcSignature"` |
| 3 | `0x5a76119` | `BadBlockRound` | struct | `block_round: u64` (`+0x08`), `last_commit_round: u64` (`+0x10`) |
| 4 | `0x5a75ee9` | `BlockAlreadyRegistered` | newtype | `H256` (`+0x01`, `0x51051b0`) |
| 5 | `0x5a76368` | `QcRoundBeforeHardfork` | unit | `"QcRoundBeforeHardfork"` |
| 6 | `0x5a764da` | `QcGenesisInvalid` | unit | `"QcGenesisInvalid"` |
| 7 | `0x5a761f5` | `QcNoQuorum` | unit | `"QcNoQuorum"` |
| 8 | `0x5a765b4` | `TcNoQuorum` | unit | `"TcNoQuorum"` |
| 9 | `0x5a76007` | `VerifyTcSignature` | unit | `"VerifyTcSignature"` |
| 10 | `0x5a76566` | `TimeoutBadQc` | unit | `"TimeoutBadQc"` |
| 11 | `0x5a75ea2` | `TcBadQc` | unit | `"TcBadQc"` |
| 12 | `0x5a75f4e` | `BlockTcQcRound` | struct | `qc_round: u64` (`+0x08`, `0x4feb500`) |
| 13 | `0x5a7640f` | `BadBlockProposer` | struct | `proposer: H160` (`+0x01`), `expected: H160` (`+0x15`) |
| 14 | `0x5a75d9a` | `BadHeartbeatAckDestination` | struct | `heartbeat_validator: H160` (`+0x01`), `expected: H160` (`+0x15`) |
| 15 | `0x5a760c4` | `EmptyValidators` | unit | `"EmptyValidators"` |
| 16 | `0x5a75c92` | `Equivocation` | struct | `known_block: String` (`+0x08`), `new_block: String` (`+0x20`) |
| 17 | `0x5a762b9` | `RpcNotFound` | unit | `"RpcNotFound"` |
| 18 | `0x5a7651e` | `RpcNoPeerResponse` | unit | `"RpcNoPeerResponse"` |
| 19 | `0x5a76926` | `RpcPeer` | newtype | `String` (`+0x08`, `0x5106740`) |
| 20 | `0x5a7633a` | `RpcBadResponse` | unit | `"RpcBadResponse"` |
| 21 | `0x5a763ba` | `NoClientBlocks` | unit | `"NoClientBlocks"` |
| 22 | `0x5a7677f` | `ClientBlockQcRound` | struct | `round: u64` (`+0x08`), `expected: u64` (`+0x10`) |
| 23 | `0x5a7698b` | `ClientBlockQcHash` | struct | `hash: H256` (`+0x01`), `expected: H256` (`+0x21`) |
| 24 | `0x5a76072` | `ClientBlockTx` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 25 | `0x5a76027` | `ClientBlockTxHashes` | unit | `"ClientBlockTxHashes"` |
| 26 | `0x5a76c34` | `ClientBlockUnexpectedCommitProof` | unit | `"ClientBlockUnexpectedCommitProof"` |
| 27 | `0x5a75b4e` | `ClientBlockMissingCommitProof` | unit | `"ClientBlockMissingCommitProof"` |
| 28 | `0x5a76a5a` | `ClientBlockMissingTx` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 29 | `0x5a76a8c` | `CommitProofChildQc` | unit | `"CommitProofChildQc"` |
| 30 | `0x5a76601` | `CommitProofGrandchildQc` | unit | `"CommitProofGrandchildQc"` |
| 31 | `0x5a76267` | `CommitProofConsecutive` | unit | `"CommitProofConsecutive"` |
| 32 | `0x5a76653` | `RpcRequest` | newtype | `String` (`+0x08`, `0x5106740`) |
| 33 | `0x5a75e70` | `NodeMsgDeserialize` | newtype | bare `Ipv4Addr` (`+0x01`, `0x51064f0`) |
| 34 | `0x5a75b9d` | `ValidatorIPMismatch` | struct | `validator: H160` (`+0x01`), `node_ip: NodeIp` (`+0x15`), `expected_ip: Option<NodeIp>` (`+0x19`) |
| 35 | `0x5a75aea` | `AddTxDuplicate` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 36 | `0x5a75b1c` | `AddTxCommitted` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 37 | `0x5a75ab8` | `AddTxNotSignedAction` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 38 | `0x5a76ad6` | `TxUnexpectedBroadcaster` | struct | `tx_hash: H256` (`+0x15`), `broadcaster: H160` (`+0x01`) — reordered vs memory |
| 39 | `0x5a76850` | `AddTxDuplicateBroadcasterNonce` | struct | `tx_hash: H256` (`+0x01`), `existing_tx_hash: H256` (`+0x21`) |
| 40 | `0x5a75f1b` | `MissingValidatorSetRound` | newtype | `Round(u64)` (`+0x08`, `0x5105bd0`) |
| 41 | `0x5a76307` | `BlockTooManyTxs` | newtype | `usize` (`+0x08`, `0x5105500`) |
| 42 | `0x5a76959` | `BlockDuplicateTx` | newtype | `H256` (`+0x01`, `0x5104c10`) |
| 43 | `0x5a759e3` | `TxTooLarge` | struct | `tx_hash: H256` (`+0x10`), `n_bytes: usize` (`+0x08`) — reordered vs memory |
| 44 | `0x5a75d68` | `SignerNotValidator` | newtype | `H160` (`+0x01`, `0x51041f0`) |
| 45 | `0x5a76686` | `CertifiedRoundsOutOfOrder` | struct | `round: u64` (`+0x08`), `certified_parent_round: u64` (`+0x10`), `committed_round: u64` (`+0x18`) |

## Mutation Controls (`12/12` ELF Mutants + `10/10` Isolated Rust Mutants)

Every ELF mutant's original bytes are verified against GNU `objdump` and checked at runtime before
patching in memory:

| ID | VA | Original Bytes (GNU `objdump`) | Patch Bytes | Vector | Result |
| --- | --- | --- | --- | --- | --- |
| E01 | `0x5a7592c` | `48 b8 48 61 72 64 66 6f 72 6b` (`movabs "Hardfork", %rax`) | `'H' -> 'X'` | `V001` | killed |
| E02 | `0x5a75f96` | `49 83 c6 08` (`add $0x8, %r14`) | `+0x8 -> +0x10` | `V016` | killed |
| E03 | `0x5a76b1b` | `49 8d 4e 15` (`lea 0x15(%r14), %rcx`) | `+0x15 -> +0x1` | `V051` | killed |
| E04 | `0x5a75a24` | `49 8d 4e 10` (`lea 0x10(%r14), %rcx`) | `+0x10 -> +0x8` | `V060` | killed |
| E05 | `0x4feb7d6` | `80 39 01` (`cmpb $0x1, (%rcx)`) | `$0x1 -> $0x0` | `V046` | killed |
| E06 | `0x4feb3bc` | `41 b9 02 00 00 00` (`mov $0x2, %r9d`) | `2 -> 1` | `V045` | killed |
| E07 | `0x5a75e8a` | `41 b9 12 00 00 00` (`mov $0x12, %r9d`) | `0x12 -> 0x11` | `V041` | killed |
| E08 | `0x4d52361` | `ba 07 00 00 00` (`mov $0x7, %edx`) | `7 -> 6` | `V001` | killed |
| E09 | `0x4e1c08c` | `45 31 c0` (`xor %r8d, %r8d`) | `41 b0 01` (`mov $1, %r8b`) | `V008` | killed |
| E10 | `0x5a765d5` | `66 c7 40 08 75 6d` (`movw $0x6d75, 0x8(%rax)`) | `'um' -> 'uX'` | `V011` | killed |
| E11 | `0x50a2478` | `80 f9 09` (`cmp $0x9, %cl`) | `9 -> 10` | `V043` | killed |
| E12 | `0x5a7673a` | `49 8d 4e 10` (`lea 0x10(%r14), %rcx`) | `+0x10 -> +0x18` | `V064` | killed |

All `10` Rust mutations (`R01..R10`) run in an isolated `tempfile.TemporaryDirectory` copy of
`src/node115-consensus` (leaving the live git worktree untouched), with an unmutated baseline check
(`rc=0` + `test result: ok.`) followed by `10/10` killed mutants asserting both `rc == 101` and
`"test result: FAILED."` (never vacuous compile failures).

## Rust Implementation & Limits

- `src/node115-consensus/src/error_serialize.rs`: `#![forbid(unsafe_code)]`, zero new external
  crates; exports `ConsensusError` (all 46 variants), `ConsensusHardfork`, `ConsensusNodeIp`,
  `ErrorJsonValue` (preserving exact `IndexMap` key insertion order), `format_hex_prefixed`,
  `format_ipv4`, `serialize_consensus_error_value`, `serialize_consensus_error_json`, and
  `CONSENSUS_ERROR_VARIANT_COUNT`.
- `src/node115-consensus/src/lib.rs`: exports `pub mod error_serialize;` and root re-exports;
  100% backwards-compatible with all existing APIs and downstream `src/hl-node`.
- `src/node115-consensus/tests/msg_serializer_emulation_115.rs`: pure-Rust zero-dependency JSONL
  parser cross-checking every one of the `65` vectors in `vectors.jsonl` byte-for-byte against
  `error_serialize` (covering all `46/46` tags).
- **Limits**:
  - This packet covers `0x5a758f0` (`<consensus::Error as Serialize>::serialize::<serde_json::value::Serializer>`).
    Any separate MessagePack or gossip `Msg` wire encoder lives at different ELF VAs outside
    `0x5a758f0..0x5a77000`.
  - No progress gate or `research/components.json` / `docs/PROGRESS.md` change is claimed here.
