# RE-010 #3912: 139 operation readers, every data operand compared with #115 in a second build

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.

## Question

`RE-001-node115-operand-content-audit` found 254 operands in 139 action-wire windows from `RE-002-node115-deps-wave-operations` whose compiled text is
not the text of #115, for example `tuple variant VoteGlobalAction::A` for `...::QuarantineUser`. The rows now stand on bodies with the names of #115:
129 from `RE-010-i3912-action-wire-named-variants-relocations-final`, 10 from `RE-010-i3912-action-wire-named-variants-2-relocations-final`. Those packets
compared the texts that `serde` messages name (`rebuild.py --texts`). Do the same bodies hold what #115 has at **every** operand that reaches data?

## Result

Yes. No registry row, body or owner is changed here.

| | |
| --- | ---: |
| windows | 139 |
| bodies of this build equal, byte for byte, to the unfilled bodies behind the rows | 139 |
| **operands that reach data: compiled content equal to #115** | **2,453 of 2,453** |
| of these, the operands that the audit lists as different | 254 |
| unwind records (range, frame program, CIE, personality, exception table, types) equal | 139 |
| operands that reach code: the compiled callee has the code of the callee in #115, outside its own operands | 4,983 |
| the callee is the empty allocator function of the harness (`sdallocx`) | 571 |
| **the callee has other code in this harness than in #115** | **386** |

`operands.tsv.xz` has one row per operand: the compiled content next to the content of #115, the verdict, and what differs further below.
A panic Location counts as equal only with the same complete path, line and column.

## What was compiled

`names.py` copies the older probe and changes names only: the names of `names.tsv` of the first named-variants packet, and in `perp.rs` `StarOperation` to
`Hip3StarOperation`, `StarAction` to `Hip3StarProxyOperation`. rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 2, 4, 8 and 32 codegen units, no LLVM
option, no added pass. serde 1.0.229, rmp 0.8.14, rmp-serde 1.3.0 and serde_json 1.0.152 are the vendored sources. `capture.py` followed each operand in the
objects. Where several builds gave the registered body, the instance with the fewest differences was taken.

## Limits

- The names were read from #115 and written into the source. That they are equal now is no evidence of its own for a name.
- The directory `/home/ubuntu/hl/code_Mainnet/z_vendor/serde` of the panic Locations was read from #115 and given to rustc as a path prefix. File, line and column come from the serde source.
- Field names and field types are those of the probe. Its enum `StarPermission` keeps an invented name; no text of these bodies contains it.
- **The callees are not the subject.** 354 of the 386 are the destructor of `VoteGlobalAction` (763 bytes here; 779 and 811 in #115): the probe's enum is not shown
  to have all payload types of #115. 32 are other instances of `deserialize_newtype_struct`. The rows of these callees rest on other packets.
- Below the callees, 3,917 of the 4,983 operands with equal callee code lead to something that differs; 3,810 of these reach the panic machinery of the
  standard library, where this build has other functions than #115. One text is wrong there: `expecting` of the probe's hex reader says
  `...byte array containing {} bytes`, #115 has `...containing {}` (0x26a1990, 0x3f14650, 0x4e39690, foundation, registered from another source).
- The table of the audit still shows the older build, so it goes on listing the 254 operands until it is made again. No gate is changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-operation-variant-operands
CARGO_TARGET_DIR=/tmp/t bash $P/build.sh /tmp/captures && python3 $P/operands.py --collect /tmp/captures   # needs cargo and pyelftools
python3 $P/operands.py --check --self-test
python3 -m unittest tests.test_operation_variant_operands_115
```
