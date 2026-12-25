# RE-008 #3906 | z_forks/reth-rpc-eth-types EthApiError Display 0x5bd7df0

Foundation (dependency vendored-crates), Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x5bd7df0, 0x5bd84d3), a complete 1763-byte function: the core::fmt::Display
impl of the 37-variant RPC API error with reth EthApiError messages (empty transaction data ..
Block access list not available for pre-Amsterdam blocks). It sits directly before the three
Displays matched in RE-008-node115-foundation-rpc-revert-error-display (0x5bd84e0),
-rpc-pool-error-display (0x5bd8670) and -rpc-invalid-tx-error-display (0x5bd8880); its two
transparent arms tail-jump through GOT slots 0x64ec260 (RELATIVE to 0x5bd8670, the pool error)
and 0x64ec258 (RELATIVE to 0x5bd8880, the validation error). The crate is the private fork
z_forks/reth-rpc-eth-types, so the window is tagged vendored-crates under foundation.

The rebuild in src/lib.rs is a thiserror 2.0.21 derive (vendored copy), rustc 1.95.0, ThinLTO,
codegen-units 16. Its function is 1763 bytes. All 1483 bytes outside the 70 relocation fields
(280 bytes) are equal to the target; 1519 bytes are equal raw. check.py (the RE-008 checker,
extended for two jump tables and two GOT tail-jump slots) also requires both jump tables
(0x940e64, 37 entries; 0x940ef8, 5 entries for the nested signing error) to send every entry to
the same arm, the 12 fmt::write templates and the write_str literals to be the same text, every
fmt::write call to use GOT slot 0x64df6f0, the 10 formatter callees to map one to one, and it
rejects a flip of any of the 1483 compared bytes. Two builds give the same bytes. offline.log has
the commands and outputs; bindings.py prints every field role.

## Layout (observed in the arms)

* byte tag at +0; payloads from +8, except the 16-aligned pool and validation errors at +0x10 and
  the align-1 payloads at +1 (Address of the state/stateDiff override error, B256 hash of the
  confirmation timeout, the 5-variant signing error with its own byte tag);
* HeaderRangeNotFound: two 40-byte block ids at +0x8 and +0x30 printed with Debug;
* RequestBeyondHead and CallManyError: u64/usize at +0x8 and +0x10; CallManyError then prints
  the message str of a jsonrpsee ErrorObject at +0x18 (ptr/len at +0x38);
* variant 16 wraps an enum whose dataful case is alloy_rlp::Error at +8 (failed to decode raw
  block {}) and whose other case (transaction failed sender recovery) is the niche value 10 of
  the rlp error tag;
* variant 31 wraps a two-case String enum (tag at +8, String at +0x10: Failed to convert
  transaction into RPC response: {} / {}); its String Display is a separate copy (0x5bd72e0)
  from the one the other String variants use (0x5bd9960), so that enum lives in another crate,
  as do its literals (0x44xxxx/0x45xxxx rodata, not this crate's 0x94xxxx);
* Other: a boxed trait object displayed through vtable slot +0x20 (0x5bdb6a0).

## Stand-ins

BlockId ([u64; 5]), Address ([u8; 20]), B256 ([u8; 32]), the ToRpcError trait and the pool and
validation errors (crate inner, inline(never) Display) only reproduce placement and the
out-of-line calls. The ext crate holds the three errors whose Display the target inlines but whose
text lives in another crate (names are inferred). jsonrpsee-types 0.26.2 ErrorObject and
alloy-rlp 0.3.17 Error are the published crates. The formatter bodies are not part of this window
and are not matched here.

## Interpretation and limits

* Observed: messages, variant order, field offsets, formatter identities by address, GOT slots,
  jump tables, the code bytes.
* Inferred: variant and field names (reth's), the inner enums of variants 16 and 31, field types
  from size and alignment only.
* Unknown: the real BlockId/Address/B256 types (alloy) and which crate defines the variant 16 and
  31 enums; payloads that this function never reads.
