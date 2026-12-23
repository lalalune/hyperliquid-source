# RE-011-node115-i11361-feecaps-writer · RPC transaction fee limits

Component `evm-rpc` · #11361 and #3922 · Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static field evidence only. Source baseline `153f76d715f41bfd283725a1f906b1842fc33dbb`.
The shared checkout advanced to `636f5ad4768ce4760ec783a4c3c56e9799c9eb8f`
during verification. The two Rust files and shared ELF readers were unchanged
between those revisions. No external source build or reference revision.

## Result for integration

For successful ordinary writes, the JSON type determines the following
contiguous field order. Both limits are present even when either value is zero.

| JSON types | In order, with unsigned input widths |
| --- | --- |
| 0, 1 | `nonce` 64, `gasPrice` 128, `gas` 64 |
| 2, 3, 4 | `nonce` 64, `gas` 64, `maxFeePerGas` 128, `maxPriorityFeePerGas` 128 |

The next key in each case is `to`. The values above are quoted minimal
lowercase hexadecimal quantities with a `0x` prefix. A separate optional
outer `gasPrice` follows `from` for types 2–4 when its own value is present.

At the baseline, `src/evm-rpc/src/handlers.rs` declares both u128 members
of `DynamicFee` but `format_tx_at` prints `gas, gasPrice, nonce` for every
transaction and omits the limits. The evidence supports taking
`Some(DynamicFee)` as the model's signal to emit both fields directly,
max first, in the dynamic sequence above. Use quoted Rust `{:#x}` on each
u128. Keep the ordinary response fields, including the separate price.
Keep both limits absent for `None`. Preserving the existing fixed branch
byte for byte would leave its ordering different from #115. This packet
does not change either branch or establish how to populate the outer price.

## Evidence

All addresses are original ELF virtual addresses, with exclusive FDE ends.
[offline.log](offline.log) records actual FDE and CIE locations, full body
digests, selected instruction bytes and operands, signed table entries,
literal slices, relocations, six ordered call sequences and negative results.
`[@VA]` resolves RIP-relative operands to linked destinations. No byte masks.

### Two JSON-RPC result paths

* The single-result writer `0x260bf60..0x260c196` uses `jsonrpc` and
  `result` at `0x260bf9e` and `0x260c0d2`. After the possible indirection
  at `0x260c120`, the two-word test at `0x260c124` selects `null` for
  (2, 0). The other edge reaches `0x260c155 → 0x22e0590`.
* The block-result writer `0x260aba0` calls `0x299e250` at `0x260ad6d`
  on its populated path. At `0x299e340` tag 2 skips `transactions`.
  Otherwise `0x299e35f` passes the field at block +0x370 to `0x25a4460`.
  Variant zero branches at `0x25a44dc` to the vector at +8 and tail jumps
  at `0x25a450e` to `0x255bc60`. A nonempty vector uses `0x255bc98`
  and then `0x255bce0` for its 0x230-byte elements, both calling `0x22e0590`.
  The block transaction-view tag and the transaction type are distinct.
* The common adapter uses the row's +0x50 envelope at `0x22e05a9`.
  It calls `0x22b32a0`, stages the first word and 0x188-byte remainder,
  then calls `0x299df00` at `0x22e080e`. The outer writer passes +0x30
  at `0x299df35` to the inner writer `0x22d9da0` at `0x299df3c`.
  The inner writer calls the same copy helper at `0x22d9dbf`.

### Type and operand selection

The tables at `0x5e939c`, `0x5e95f8` and `0x5e960c` hold signed 32-bit
offsets relative to each table base. For the checked raw words 0 through 7
except 6, the index is 3 below 3, otherwise the word minus 3. Each final arm
pairs the four-byte `type` slice at `0x45a144` with a three-byte label
at `0x5eaa23 + 10 * index`. The labels determine the types in the table.
Offsets are relative to the selected payload base in the field writer.
The last column lists the two cap calls or the single fixed-price call.

| Type | Raw word | Final arm | Writer | Fee offsets | Call sites |
| --- | --- | --- | --- | --- | --- |
| 0 | 3 | 0x22da045 | 0x2988400 → 0x2961fa0 | +0x30 | 0x296203c |
| 1 | 4 | 0x22da414 | 0x298a150 | +0x40 | 0x298a205 |
| 2 | 5 | 0x22da1d2 | 0x2989880 | +0x40, +0x50 | 0x298995e, 0x298998b |
| 3 | 2 | 0x22da314 | 0x2989ad0 | +0x50, +0x60 | 0x2989db4, 0x2989de1 |
| 3 | 0 or 1 | 0x22da314 | 0x2989ad0 | +0x90, +0xa0 | 0x2989bfd, 0x2989c2d |
| 4 | 7 | 0x22da0d6 | 0x2989610 | +0x40, +0x50 | 0x29896f1, 0x298971e |

For types 0, 1, 2 and 4 the staged payload begins at envelope +0x10.
Types 1, 2 and 4 use the borrowed pointer selected by subtraction overflow
against 0x8000000000000000. The type-3 writer unwraps its pointer at
`0x2989b00` and tests the payload word against 2 at `0x2989b07`. Its
base includes the tag. The two calls to `0x2331060` at `0x22b3336` and
`0x22b3371` use +0x10 and +0x50 respectively. The same four limb offsets
+0x40, +0x48, +0x50, +0x58 within that copied portion explain both rows.
The ordinary dynamic offsets relative to the envelope are therefore
+0x50 and +0x60. The alternate type-3 layout has a further 0x40 displacement.
Which producers supply that layout remains open.

`maxFeePerGas` is the 12-byte slice at `0x6018e8` and
`maxPriorityFeePerGas` the 20-byte slice at `0x6018f4`. Each field
passes the literal through RSI, its byte length through EDX and the address
of a payload pointer through RCX. The checker walks adjacent instructions from
`nonce` through the last fee or gas call and checks the next key. Each call
tests RAX and branches away on failure. No value test skips a zero limit.
The fixed writers instead reference the eight-byte `gasPrice` at `0x459ac8`.
Neither cap slice has a direct RIP reference in those fixed writers or in
the common outer writer.

At `0x22e06e4` the unsigned comparison of the wrapping raw word minus 5
against -2 suppresses the outer price for raw 3 and 4. The low presence bit
at row +0 must also be set. The resulting flag reaches outer +0x1c0 and
the test at `0x299dfdc`. If present, `0x299dffc` calls `0x2595980`,
which selects the wider formatter `0x29fcd50` for the zero-extended price.
This flag does not control the two inner limits.

### Width and text

* Types 2 and 4 call `0x250e8f0` for both limits. Type 3 calls `0x262d460`
  for both in each layout. The same 16-byte loads at `0x250e97a` and
  `0x262d4e4` feed `0x29fcf00`. The fixed price also uses `0x250e8f0`.
  Nonce and gas use `0x250e2a0` or, for type 3, `0x262d690`, with
  eight-byte loads feeding `0x29fcce0`.
* Both sizes use `c1 20 00 80 60 00` at `0x6021e2`. Slot `0x64df6f0`
  resolves to `0x1680500`. It reads flags 0x60800020 with zero width
  and calls the argument formatter at `0x1680666`. The u128 formatter
  tests the upper word at `0x29fcf04`. The nonzero path shifts across
  both limbs by four bits and stops when both are zero. The other path
  emits a digit before testing the shifted low word. Both build digits
  backwards from `0123456789abcdef` at `0x455d40`.
* Slot `0x64dfa00` resolves to `0x167e9d0`. Bit 0x800000 selects the
  two prefix bytes at `0x4790cd`. The sign sentinel bypasses sign output
  at `0x168627a`. Prefix then digits reach the buffer via vtable +0x18.
  The 128-bit path uses `0x2b414c0`, the 64-bit path `0x2b41530`.
  `0x25bf160` quotes the key and formatted buffer with byte 0x22.
  The escape table at `0x946dcc` has zero entries for all their characters.
  The ordinary append path reaches the imported memcpy slot at `0x22f308e`.

Derived boundary expectations for either limit are `"0x0"`, `"0xf"`,
`"0x10"`, `"0x10000000000000000"` at 2^64 and
`"0xffffffffffffffffffffffffffffffff"` at 2^128 − 1. These are static
inferences from the loops. No runtime transaction fixtures were used.

## Offline replay

Run at repository root on Linux x86-64 with Python 3.14.10 and Capstone
5.0.7 for byte-identical log headers. The checker uses the repository's
`elf_index.sections` and `fde_extents.eh_frame_records`.

```sh
set -eu
p=research/work-items/RE-011-node115-i11361-feecaps-writer
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
```

The recorded run used `python3 -B "$p/verify.py" > "$p/offline.log"`.
All 36 selected FDEs decoded to their checked ends, seven relocation
bindings were checked, and all six field sequences passed. All 24
single-change controls failed at their intended witnesses after digest
verification. They include swapped offsets, wrong spelling and lengths,
reversed branches, a narrow helper substitution, and altered prefix,
digit and quote operands. Only in-memory copies change. The restored
replay matched the original observations.

## Scope and limits

Prior leads were the [receipt inputs](../RE-011-i3922-receipt-effective-price/),
[block writer](../RE-012-node115-i11361-uncles/), [system transactions](../RE-011-i3922-system-tx-builder-115/),
[adapter](../RE-002-node115-alloy-rpc-transaction-serialize/),
[legacy writer](../RE-011-i3929-p12-legacy-tx-json/),
[RPC inventory](../RE-011-i3922-evm-rpc-owned-inventory/inventory.tsv) and
[hex helpers](../RE-002-node115-ruint-hex-link/). This trace connects both
RPC result shapes to the cap operands and emission branches independently.
The typed field order in `src/evm-rpc/src/system_tx.rs` agrees.

Assumes valid tags and pointers, ABI-preserved registers, ordinary copies,
successful helper returns and sufficient output capacity. Selected copy
operands and dispatch edges do not prove all intervening paths or aliases.
Handler reachability, other fields, price computation, error handling,
allocation and unwind paths are outside this result. No captured execution,
implementation change, build, byte comparison, coverage or gate claim.
Repository-wide checks and source integration belong to the coordinator.
The next check is a source-only reply comparison with unequal limits
straddling 2^64 and a present zero priority fee.
