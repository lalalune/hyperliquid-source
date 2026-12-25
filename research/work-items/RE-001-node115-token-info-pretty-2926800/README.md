# RE-001 #3923 · Second pretty-JSON TokenInfo writer (0x2926800)

Component assets. Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static ELF VAs; the node is never run.
One complete .text FDE [0x2926800, 0x2926b57), 855 B, no LSDA. It was on the abci-p01 part list (address
proximity only); the keys and callees make it the spot token record (TokenInfo) Serialize of assets.

## Observations

- The parent 0x25457c0 (a pretty collection writer, registered as node115-dcopy-25457c0) calls it at 0x254592f.
- 0x293bcc0, the out-of-line SerializeStruct::end it calls, writes a newline and the indent string: the formatter
  is serde_json PrettyFormatter. This is a second copy of the pretty writer next to 0x5a288f0
  ([RE-001-node115-token-info-pretty](../RE-001-node115-token-info-pretty/)), compiled in another codegen unit.
- Field order and keys: deployer, spec, spots, deploy_time, deploy_gas_wei, deploy_gas_token inline; evm_contract,
  full_name, seeded_usdc through 55-byte out-of-line serialize_field copies with the key folded in; then
  non_circulating_users inline (direct call of serialize_entry 0x2594f30); then deployer_trading_fee_share,
  frozen_users, annotation (only when present) out of line, and end out of line.

## Result

[replies.rs](replies.rs), built by [build.sh](build.sh) (rustc 1.95.0, -O, overflow checks, ThinLTO, 16 codegen
units, the locked RE-006 harness dependencies and serde_json 1.0.154 with serialize_key held out of line), compiles
to an 855-byte TokenInfo Serialize that equals the target in all 727 bytes outside its 32 four-byte relocation
fields (736 / 855 raw-equal). [check.py](check.py) decodes every field of the target: 21 call targets, each resolved
to the same role as the source symbol (serialize_entry x5, serialize_key x2, TokenSpec, collect_str, six field
helpers with their keys checked inside the helper, end, reserve x3), 3 GOT slots (panic, Error::syntax,
add-overflow; their R_X86_64_RELATIVE targets checked), 8 literals and the two panic Locations
(serde_json/src/ser.rs 664:42 and 2022:9). The 14 interpreted CFI rows agree. Flipping the low bit of each byte, or
dropping the last byte, is rejected (856 / 856 controls). Relocation values come from #115 itself; this packet
does not link.

## Inferences and probe settings (not claims about the original source)

The source is a model. Call boundaries were reproduced with probe settings, listed in [offline.log](offline.log):
an inline-never generic field helper for the out-of-line fields, an inline-never end wrapper, a UserSets record so
the set entry writer has three callers (as 0x2594f30 has), and the fee share passed as a reference to a reference
so the single-caller helper keeps a pointer argument. With those the root body matches; the helpers do not all
match (fee helper 193 B against 55 B, serialize_key 522 against 520, collect_str 306 against 316, four
serialize_entry extents differ). No helper credit: every callee is already registered by other packets.

Credit: 1 new window, 855 B (node115-token-info-pretty-second-2926800 in research/byte-windows/fp-assets.json).
No gate change.

## Reproduce

From the repository root (Python 3.12, pyelftools, Capstone, rustc 1.95.0):

    python3 research/work-items/RE-001-node115-token-info-pretty-2926800/check.py --check OUTDIR
    python3 tools/run_tests.py --only tests/test_assets_token_info_pretty_second_115.py
