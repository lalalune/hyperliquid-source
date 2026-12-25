# Lane B notes: open action-wire and dex-registry functions of node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

No window is registered here. These notes record what the binary shows about four of the largest open
functions of lane B, so that the next build can start from it. [laneb.py](laneb.py) and [variants.py](variants.py) reproduce every number
in the first two sections from the ELF alone; its output is in [offline.log](offline.log).

## 0x538cd30 and 0x5397b50: one generic function, two layouts

Both are 44,573 bytes and 8,182 instructions, but the shape table gives them different shape numbers.
Comparing them instruction by instruction:

- 6,621 instructions are identical.
- 1,384 differ only in a branch target or a rip-relative referent. Their callers differ too: the first is
  reached from a "timed" dispatch wrapper and the second from a "recording" one.
- 177 differ only in a struct offset. 175 of these are 0xb70 (2,928) bytes larger in 0x5397b50. In the
  other two (`add rbx` at +0x9256 and `add rbp` at +0x9af1), 0xb9b becomes 0x7c0.

So one source function covers both. It is instantiated for two type arguments. The type argument changes
the size of one field of the state, and rustc's field ordering then moves the fields after it by 0xb70.
The two unshifted offsets are fields that rustc placed in a different order in the two layouts. The code
is exchange state handling (the callees include `spot_deploy_set_deploy_state_flag` and a flag setter),
not a decoder. This harness family does not reconstruct it.

## 0x3b3a5a0 and 0x3b2db30: `SpotDeployAction` from buffered contents

- 0x3b3a5a0 (62,386 bytes) is the MessagePack-error copy. Its only caller is 0x3b5c2e0 (1,087 bytes).
- 0x3b2db30 (51,810 bytes) is the serde_json-error copy. Its only caller is 0x3b5bf90 (835 bytes).

The callers have the size of `ContentDeserializer::deserialize_enum`. The callees are the `SpotDeployAction`
field visitors (2,833 and 2,816 bytes), the variant key strings (`registerToken2`, `userGenesis`,
`noHyperliquidity`, `nSeededLevels`, `evmExtraWeiDecimals` and others), and the `TokenSpec` struct reader
0x39c76e0 (4,607 bytes). The `TokenSpec` reader is called four times from 0x3b3a5a0 (the sequence and map
forms of `RegisterToken` and `RegisterToken2`) and twice from the newtype reader 0x3aa3f40. So these two
functions are the enum's `visit_enum` with `variant_seed` and every struct-variant reader inlined.

[variants.py](variants.py) walks the byte compares of the two variant visitors, 0x3b516c0 (2,833 bytes, called
by 0x3b3a5a0) and 0x3b50bc0 (2,816 bytes, called by 0x3b2db30). Both accept the same 16 names, and each name
maps to the same index as in the RE-010 `SpotDeployAction` definition. The indices run from 0
`registerToken` to 15 `disableQuoteToken`. So the variant list and order are settled. What remains is a
code-generation difference, not a type difference.

## Harness observations (one box build, not saved as evidence)

One build of the RE-010 action harness had 16 codegen units, the settings of `rebuild.py` and the change
below. It shows:

- `deserialize_enum` with the serde_json error is 835 bytes, the same as 0x3b5bf90. The MessagePack copy is
  1,114 bytes against 1,087.
- The harness does not inline the enum body. `visit_enum` (1,116 and 1,199 bytes) calls `variant_seed` (694
  and 426 bytes) and 15 struct-variant readers out of line. One reader is shared by the four `{ token }`
  variants. The out-of-line parts add up to about 46 KB (JSON) and 56 KB (MessagePack), against 51,810 and
  62,386. So the next step is to find the build in which LLVM inlines the variant readers (codegen units, or
  where the enum is used first), not to change the types. A 1-unit build was started and then stopped,
  because the build box was paused.
- `CreateVaultAction` from contents: with `max_usdc_fee: Option<Units>`, the MessagePack reader calls a
  674-byte `deserialize_option`, as the target does (0x200d600). It is 6,764 bytes against 6,834. Still
  different:
  - the target calls the `IntoIter<Content>` drops (172 bytes, 3 times) and the `IntoIter<(Content,
    Content)>` drop (204 bytes) out of line;
  - the target calls a 595-byte `deserialize_u64` 4 times, where the harness calls a 610-byte one;
  - the harness calls `Unexpected::fmt` twice.

  The serde_json copy is 5,295 bytes against 5,293. The only callee differences are the same drops
  (172 × 3, 204 × 1) on the target side and a 94-byte call (2 ×) on the harness side.
- `SetGlobalAction` from contents. The target's readers of `pxs` (666 bytes) and `externalPerpPxs` (366 bytes)
  are `deserialize_newtype_struct` bodies that call `deserialize_seq` and `deserialize_any` out of line. That
  is one newtype level, as in the RE-010 definition. A second level (`UnvalidatedMap`) does not fit. The
  harness inlines both. The action's own drop is 399 bytes against 381 (0x21d9280). The target tests a
  `pxs` element string with one signed compare (`test; jle`); the harness uses a niche compare and a zero
  test.

Main already covers both actions, so this packet changes no shared source:

- RE-005-i3912-create-vault-content registers the `CreateVaultAction` readers 0x3a08700 and 0x3a88d40. Its
  work copy uses `Option<Unvalidated<u64>>` and also reports that `Option<Units>` reproduces both parents.
  The copies 0x2080ee0, 0x56aa8a0 and 0x20f9610 are in `exact-copies.json`.
- RE-008-i3912-oid-global-set-readers and RE-005-i3912-buffered-set-global cover the `SetGlobalAction`
  readers 0x2076110, 0x2095900, 0x3a30950, 0x3a651e0 and 0x56cfd70. RE-005-action-setglobal-drop-21d9280
  covers the drop 0x21d9280.

So an `Option<Units>` edit of `src/node115-alt-trading-action-deserialize` would gain no window here. It
would also change the code of every harness that builds `Action`, so it was dropped.
