# RE-012: node #115 `vaultSummaries` request binding, handler envelope and JSON response

- Component ID: `info-api` (issue #3921, task RE-012)
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes)
- Source commit / reference commit: repository base `deced99b0d84b428922b462becbb12f25383f968`; no external reference source
- Claim status: observations are byte-, table- and relocation-bound; inferences are labelled; open items are listed at the end
- Scope included: one request kind, `vaultSummaries`, traced from its JSON `"type"` string through:
  - the deserializer;
  - the `abci_state_info_handler` dispatch arm;
  - the pending, ready and drop (cancellation) paths;
  - the HTTP result conversion;
  - the complete JSON body writer.
- Scope excluded:
  - what the vault-summary cache returns (`0x2969340` internals beyond its state byte and drop glue);
  - the `leader` filter semantics;
  - the HTTP rendering of the serializer error branch;
  - every other request kind.

This continues the [refresh-trigger](../RE-001-node115-vault-summary-refresh-trigger/README.md) and [final-query binding](../RE-001-node115-vault-query-future-binding/README.md) packets. Those packets entered at `0x2969340` and stopped at its 24-byte result. No packet in main binds that function to a request kind or traces the result to response bytes. The [perpDexs response packet](../RE-015-node115-perp-dexs-response/README.md) did the same for another kind (`0x600060[35]`), and this packet follows its method.

The record writer `0x2ed7b10..0x2ed7cd6` is already registered as the byte window `VaultSummaryApi` by the [wave-4 serialize census](../RE-001-node115-first-party-serialize-wave4-census/README.md). That census allocates it to `vaults` and authenticates six of the seven keys. It does not cover `relationship`, which the separate helper `0x2ed9040` emits, and its window is not raw-equal. This packet does not re-register the window. It adds:
- the request and dispatch binding;
- the record layout;
- the value encodings;
- the relationship encoding.

## Result

| Stage | Evidence (linked ELF VA) | Result |
| --- | --- | --- |
| Tag string | `0x2744200` length table `0x5f4ee8[14-4]` -> `0x27446e0`; compares `"vaultSum"` at +0 and `"ummaries"` at +6 | field index **14** (`0x2744b4f`) |
| Tag dispatch | `0x273ebc0`, tag key `"type"`, table `0x5f46ac[14]` -> `0x273ee22` | calls `0x1fbc350` |
| Variant content | `0x1fbc350` writes `0x8000000000000036 - 0x29` on both the map and sequence paths. Its `Expected` vtable `0x6438178+0x18` -> `0x2773310` prints `struct variant NodeInfoRequest::VaultSummaries`. | discriminant **`0x800000000000000d`**, 21 payload bytes at +8..+0x1d |
| Handler arm | Poll `0x29738e0` (vtable `0x6441e80`: drop `0x29ebca0`, size `0x1f0`, align 8). Its two panic `Location` records are `info_server/src/abci_state_info_handler.rs` lines 156 and 198. State 0 computes `index = d<0 ? d+i64::MIN+1 : 0`. | `0x600060[14]` -> **`0x2975b46`** |
| Inline future | `0x2975b46` copies request +8..+0x1d into the future at outer+0xd0. It clears the inline future's state byte (+0x25, i.e. outer+0xf5) and calls `0x2969340`. | |
| Pending | first result qword `i64::MIN` (`neg`/`jno`) | outer result tag **`0x3a`**, outer state **16** |
| Resume | `0x5fff80[16]` -> `0x2975b9b` | polls the same inline future again |
| Ready | Drops the inline future (`0x29e9e00`). Stores tag **`0x11`** with the 24-byte result: the first qword at +8, 16 bytes at +0x10. | outer state 1 |
| Cancellation | outer drop `0x29ebca0`, `0x600a70[16]` -> `0x29ebcef` | Calls `0x29e9e00(outer+0xd0)`, which frees a boxed sub-future only in inner state 3 (+0x40/+0x48) or in state 4 with byte +0x58 == 3 (+0x48/+0x50). It frees nothing in the other states. |
| HTTP caller | `0x2e3ed10` boxes 0x1f0 bytes with vtable `0x6441e80` and polls slot +0x18. It treats `0x3a` as pending and calls GOT `0x64e8930` -> `0x2f00c30`. | |
| Result conversion | `0x2f00c30`: `index = tag-2` (tag<2 -> 21), `0x642598[15]` -> `0x2f01059` | `0x2ef7330(out, &payload[8..])` then drop `0x2f03ca0` |
| Body | `0x2ef7330`: 128-byte buffer, then `0x2eb9880`. Success stores `application/json` and 16-bit 200 at +0x88. Error stores 1 and raw `0xc2`. | Twin of perpDexs builder `0x2ef5530`. After RIP resolution and branch rebasing, all 182 instructions match except the body serializer call. |

The 24-byte inner result is used directly as the `(cap, ptr, len)` vector. The only test is the `i64::MIN` Pending niche. The body writer reads ptr at +8 and len at +0x10 (`0x2eb988b`, `0x2eb988f`). The drop `0x2f03ca0` reads cap at +0 and frees `cap*0x78`. No error variant exists between `0x2969340` and the HTTP body. A failure can surface only as a panic or as the serializer error branch.

### Response body

`0x2eb9880` writes `[`, then each 0x78-byte record through `0x2ed7b10` separated by `,`, then `]`. When the length is 0 it jumps straight to `]`, so an empty vector is `[]`.

`0x2ed7b10` writes `{`. Each field goes through a `serialize_field` helper with the same prologue: a `,` unless the compound state byte is First, a quoted key escaped through `0x2ecabd0`, and a `:`. A closing `}` follows through `0x2ee9e50`. The fields are emitted in this order:

| # | Key | Record offset | Helper chain | JSON value |
| ---: | --- | ---: | --- | --- |
| 1 | `name` | +0x20 String (cap, ptr +0x28, len +0x30) | `0x2ebc990` -> `0x2ecabd0` | `"` escaped text `"` |
| 2 | `vaultAddress` | +0x48, 20 bytes | `0x2ec45d0` (scratch 42, length 20) -> `0x2ede1b0` (r8 := 0) -> GOT `0x64e4d08` -> `0x2eabb50` | `"0x` + 40 lowercase hex digits `"` |
| 3 | `leader` | +0x5c, 20 bytes | same as `vaultAddress` | same |
| 4 | `tvl` | +0x38, binary64 | `0x2ebfd30` -> `0x2edf980` -> GOT `0x64e5bd8` -> `0x44a61d0` (template `c5200000700a0000` at `0x459898`) -> `0x2ecabd0` | `"` decimal text `"` |
| 5 | `isClosed` | +0x70, bit 0 of a byte | `0x2ebc090` | `true` / `false` |
| 6 | `relationship` | +0x00 tag, payload +0x08 | `0x2ed9040` -> `0x2ec0590` -> `0x2ed8c30` | object, below |
| 7 | `createTimeMillis` | +0x40, qword | `0x2ebf720` -> `0x2eac1f0` | unsigned decimal |

- **Hex.** `0x2eabb50` writes `0x`. It then writes nibbles from `0123456789abcdef` at `0x455d40`. It skips the first high nibble only when `r8b` is set and that nibble is 0, and `0x2ede1b0` clears `r8d`. The returned text is written as a JSON string. The zero-length branch writes the string `"0x"`, but the callers here always pass 20 bytes.
- **Integer.** `0x2eac1f0` formats `rsi` in a 20-byte buffer through the digit-pair table `0x640929`. It has no sign branch.
- **Relationship.** The writer at `0x2ed8c30` branches on the qword at +0:
  - 0 writes `{"type":"normal"}` (record `0x6460f28`);
  - 1 writes `{"type":"child"}` (record `0x6460f50`);
  - any other value writes `{"type":"parent","data":{"childAddresses":[...]}}` (record `0x6460f78`).

  All three records carry enum name `VaultRelationship` and variant indexes 0, 1 and 2. `0x2ebd0a0` writes the variant name (record +0x10 ptr, +0x18 len) as a JSON string.
- **childAddresses.** `0x2ec9560` -> `0x2ed8660` -> `0x2ec1b70` reads a B-tree header (root +0, height +8, length +0x10) from payload +8. It writes `[]` when the length is 0. Otherwise it descends through `edges[0]` at node+0xe8 to the first leaf and walks keys in order. Keys are 20 bytes at node+8+20*i, with `parent_idx` at +0xe4 and `len` at +0xe6. Each key goes through the same 42/20 hex adapter. The geometry gives 11 keys per node (`(0xe4-8)/20`).
- **Drop.** The record drop (`0x2f03ca0`) frees the name at +0x20/+0x28. It drops +8 only when dword +0 >= 2. Both match the layout above.

The helper identities come from registered byte windows:
- `0x2ecabd0` is serde_json 1.0.154 `format_escaped_str_contents` ([string-writer link](../RE-002-node115-json-string-writers-link/README.md));
- `0x2eabb50` is impl-serde 0.4.0 `to_hex_raw` ([hex bindings](../RE-002-node115-rust-impl-serde-hex-bindings/README.md));
- `0x2eac1f0` is the serde_json u64 writer ([integer link](../RE-002-node115-json-vec-integers-link/));
- `0x2ee9e50` is `Vec<u8>` `put_slice`.

The checks above re-derive the behaviour these packets rely on from instructions.

Inferences, not byte claims:
- **tvl formatting.** The `tvl` text is `format!("{x:.10}")`, trimmed of trailing zeros down to `.0`, with exact `-0.0` mapped to `0.0`.
  - The template bytes and helper chain are identical to those that the [delegator-summary packet](../RE-015-node115-delegator-summary-json/README.md) resolved with compiler probes.
  - The [order-status packet](../RE-001-node115-order-status-nested-fields/README.md) established the trimming. The compare sites are checked here.
- **childAddresses order.** The node geometry matches std `BTreeSet<[u8; 20]>` (`LeafNode` of 0xe8 bytes, capacity 11). The output order is therefore ascending lexicographic byte order. This assumes the key type's `Ord` is the byte array's.
- **Address type.** The address writer matches the shape of impl-serde `serialize_raw` with a `[u8; 2 + 2*20]` scratch: a 20-byte fixed hash such as `H160`.
- **Status 200.** It is set by the shared builder body, as the perpDexs packet established for its twin.

## Reproduce

Static only: the captured binary was not executed or emulated, and no network was used. Tools: Python 3.12.3, Capstone 5.0.7, Ubuntu LLVM 18.1.3 `llvm-objdump`, Linux x86-64.

```sh
python3 research/work-items/RE-012-node115-vault-summaries-response/verify.py --controls
python3 research/work-items/RE-012-node115-vault-summaries-response/export_disassembly.py   # regenerates disassembly.llvm.txt
(cd research/work-items/RE-012-node115-vault-summaries-response && sha256sum -c MANIFEST.sha256)
```

## Evidence

- `verify.py` authenticates the whole image (size and SHA-256) and parses three structures:
  - section headers;
  - `.rela.dyn` RELATIVE entries;
  - the `.eh_frame_hdr` search table.

  It decodes each of the 31 cited FDEs linearly from its start and requires the decode to end exactly at the FDE end. It then checks:
  - 375 instruction texts, with RIP operands resolved to absolute targets;
  - 23 strings and tables;
  - 15 relocations;
  - 16 data qwords;
  - 8 jump-table rows and their in-FDE extents;
  - the 8-byte format template.
- Derived relations are recomputed from decoded immediates, not restated:
  - the tag text;
  - field index 14 and discriminant `0x800000000000000d`;
  - dispatch index 14;
  - the pending tag and resume state, and ready tag 17;
  - the response row;
  - the record field order, recovered from the writer's own `lea`/`mov edx`/`call` triples;
  - the relationship records, read through their relocations;
  - the B-tree node geometry;
  - the two panic `Location` records;
  - the instruction-level twin comparison with `0x2ef5530`.
- `records.json` is the regenerated observation set. Default mode fails if it differs from a fresh derivation.
- `disassembly.llvm.txt` is raw `llvm-objdump` output for 39 windows covering the same sites. It comes from an independent disassembler.
- `--controls` applies 20 single-site corruptions to real bytes in memory and expects each to be rejected. The digest guard is bypassed for the mutated copy. The corruptions are:
  - tag index, compare word and discriminant delta;
  - dispatch row, pending state, ready tag and response row;
  - record stride, key length, field offset and address length;
  - relationship index, poll relocation and cancellation drop offset;
  - content type and success status;
  - hex table case and hex skip flag;
  - the variant-length offset of the tag writer;
  - the B-tree edge offset.

  Result: 20/20 rejected.

## Implementation and comparison

`src/info-api/src/response/vault_summaries.rs` is an independently written writer for this body. It reuses the crate's existing `{:.10}` amount helper and the serde_json-compatible string escaper.

`src/info-api/tests/vault_summaries.rs` reads this packet's `records.json` and checks the writer against it:
- request tag `vaultSummaries`, index 14 and payload field `leader`;
- the seven-key order;
- the three relationship variant names;
- the B-tree key size and capacity;
- the emitted order of 30 children inserted in reverse.

Unit tests fix the exact bytes for:
- the empty array;
- one complete record;
- record separators;
- `-0.0`, `0.1 + 0.2` and `100.0` amounts;
- `u64::MAX`;
- every relationship form, including a parent with no children;
- quote, backslash, control, DEL and non-ASCII names;
- all-zero addresses.

The writer takes records as supplied. It does not reconstruct the cache read, so no end-to-end equivalence and no byte-window match are claimed. The crate's documented clippy gate currently fails on three lints that predate this change (`src/position/caller.rs:36`, `:75` and `src/position/store.rs:73`). With exactly those two lints allowed, clippy passes with `-D warnings` for this change.

## Results and limitations

- Measured: 31 complete FDEs whose boundaries are checked. Instruction-level claims cover only the listed sites, not whole function bodies.
- Open:
  - What `0x2969340` actually returns for a given state. That needs the cache read path through `0x29bb680`, `0x297f560` and `0x2979c10`, and what the `leader` option does there.
  - The meaning of the raw `0xc2` error value and its HTTP rendering.
  - The unwind landing pads of `0x29738e0` around the `0x2975baa` call.
  - Inner states 5 to 8 of `0x2969340`. The drop glue frees nothing for them.
- No acceptance gate is requested; #3921 remains 0/4.
- Next question: which snapshot fields does the `small_vault_summaries_get` path read to fill each 0x78-byte record, and is any field derived during the copy? For example, is `tvl` computed from account value? After that, compose that read model with this writer.
