# RE-005 #3912 · Pretty JSON address fields

Component action-wire. Linux x86-64 node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference fd323eac2a. Static analysis and offline compilation only.
No captured executable or compiled driver was run.

## Evidence

At each direct call in the FDE starting at 0x36aef70, the preceding
instructions advance the payload pointer by eight and supply Action,
the variant name, type and the camelCase tag. The census checks the four
pointer/length pairs and E8 destination and retains the 100-byte blocks.
The following are complete .text FDE extents, with exclusive ends.

| Name | Call | VA range | Raw equal | Outside relocations |
| --- | --- | --- | ---: | ---: |
| TokenDelegate | 0x36af903 | 0x44c3750..0x44c3964 | 456/532 | 448/448 |
| LinkStakingUser | 0x36afcb4 | 0x44c5780..0x44c596d | 424/493 | 417/417 |
| UserDexAbstraction | 0x36b1279 | 0x44c9b40..0x44c9d2d | 424/493 | 417/417 |
| UserPortfolioMargin | 0x36b04e4 | 0x44cb700..0x44cb8ed | 425/493 | 417/417 |
| StakingLinkDisableTradingUser | 0x36b0b0f | 0x44cece0..0x44cef08 | 482/552 | 476/476 |

After signatureChainId and hyperliquidChain the writer calls 0x4713ba0
for user, tradingUser or validator. At 0x44c5855 the input is
payload+40. The available space check branches at one byte or less,
reserving two at 0x44c595c. At 0x44c5879 it stores 0x203a little-endian.
The zeroed stack output, length 42, input pointer, length 20 and serializer
go to 0x3ee7590. Success sets the byte at serializer+32. The three 493-byte
arms write isFinalize or enabled at payload+61 and nonce at +32. StakingLinkDisableTradingUser
inlines the second key and separator before the call to 0x43cdf40. The
tagged error path supplies 10 to the syntax helper, and the unreachable
path references ser.rs line 664 column 42. The file name lengths differ
between the node and the build. The census retains hashes and coordinates.

## Implementation and comparison

TokenDelegate passes validator at +48, wei at +32, isUndelegate at
+69 and nonce at +40. The call at 0x44c38a1 uses 0x4648c20 for wei.
Inlining the two u64 methods keeps this entry outlined while the
20-byte address path still inlines. Stake models wei as a u64.
The driver models the fixed bytes with a shared hexadecimal encoder. A
second width (32 into 66) prevents specialization to a single length.
The U256 and network serializers encourage outlined entry calls. Aux and
other companion uses control optimization only. These types and compiler
choices are inferences. The locked RE-010 harness supplies the dependencies.
profile.py outlines serialize_key and Error::syntax and requests
inlining of serialize_u64 and Formatter::write_u64
in a scratch copy of serde_json 1.0.154. It specializes the serializer
to borrowed writers, forwarding the inner writer to write_u64. No target
bytes enter the build.

Two builds gave identical object excerpts and comparison records. Each
symbol has its own object section, FDE and literal bindings. The 493-byte
shapes have distinct name operands. No helper or extra twin credit.
Of 2,563 bytes 2,211 agree raw. All 2,175 bytes outside 97 four-byte
RELA fields agree in the objects and linked bodies. No raw-equal function.
Only PC32, PLT32 and GOTPCREL operands with addend -4 are masked.
bodies.bin contains object bytes before linking. census.json records each
offset, symbol, data reference, GOT resolution and raw difference. CIE and
FDE length, range and program match, excluding initial PC and CIE distance.
No arm LSDA. Each target byte is flipped separately. Off-mask changes
fail, masked changes move the destination, and truncation fails.

Eight distinct callees also agree outside relocations for both objects
and linked code. Six of those have equal CFI (0x4649840, 0x4649af0,
0x43cdf40, 0x43bd910, 0x4648c20 and 0x1680e60). Syntax at 0x5c54800 has an open
exception table comparison. The end helper at 0x44f4f10 has four extra
trailing zero bytes in its compiled FDE. The stock writer control retains
all five arm matches. Its 258-byte wei entry has equal CFI but 31 differences
outside relocations. At offset 73 the node loads the writer into rbx before
the conversion call at 0x4648c70. The control loads it into r14 after
conversion. Passing the inner writer removes all 31 differences.

Five lengths differ (compiled/node bytes)
0x471ba50 642/784, 0x466ce30 992/253, 0x4643540 204/334,
0x4713ba0 377/520 and 0x3ee7590 84/260. No vtable call observed in
the five arms. Nested calls, data placement, whole-component ownership,
runtime behavior and identity remain open. No gate change.

## Reproduce

Run from the repository root with fresh output directories. offline.log
includes tool versions, hashes, the two build logs and both comparison
runs. The original source staging directory was work/refined13/RE-005-i3912-pretty-address. Tests
also replay directly from committed excerpts without a compiler.

```sh
d=research/work-items/RE-005-i3912-pretty-address
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/replay-address-a
bash "$d/build.sh" work/replay-address-b
python3 -B "$d/census.py" --builds work/replay-address-a work/replay-address-b
python3 -B "$d/census.py"
bash "$d/writer-control.sh" work/replay-address-control
python3 tools/byte_window_overlaps.py
```

The driver uses rustc 1.95.0, ThinLTO, 16 codegen units, optimization
level 3 and overflow checks. Lowering the inline threshold from 250 to
245 gives 393/347/347/347/424 bytes in table order. Earlier tests
with Units for wei and only the two no-inline hints gave 623/508 bytes
for TokenDelegate at 250/245. Using Stake and forcing write_u64 alone
gave 632 at 250. Neither trial earns credit. Next investigate the fixed-byte
encoder at 0x3ee7590, particularly the boundary between formatting
and writing the resulting string.
