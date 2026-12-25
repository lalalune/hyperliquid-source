# RE-004 #3913: the third pretty JSON writer of DayRates (0x3c1ba40)

- Component: fees (RE-004); dependencies: serde 1.0.229, serde_json 1.0.154, chrono 0.4.38 (vendored in this repository). Issues: #3913.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3716fc598d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type and function names, which come from the harness.
- Static comparison only. Nothing from the node is run. No gate is requested.

**Result.** 1 complete function of the node (789 bytes, 715 equal without masking) equals what rustc 1.95.0 emits for the independently written harness in this packet, outside the 4-byte relocation fields.

| Node function | Bytes | Fields | Compiled function |
| --- | ---: | ---: | --- |
| `0x3c1ba40..0x3c1bd55` | 789 | 21 | `<daily::vip::DayRates as serde::Serialize>::serialize, pretty JSON` |

**Question.** The review of fees (packet RE-004-node115-fees-independent-review, PR #20781) lists 0x3c1ba40 without an owner. It had no window in the registry.

**Observed.** The function writes an object with the one-letter keys `b`, `n` and `e`: `b` and `n` are four rates each and are left out when all four are zero (a NaN or any other value is written), `e` at +0x40 is a date. The two sibling copies 0x5497eb0 and 0x28b6160 (821 bytes, packet RE-004-node115-fees-day-rates) have chrono's `collect_str` call in the body. This copy is 32 bytes shorter: it calls `<NaiveDate as Serialize>::serialize` at 0x46f3a10 instead. Its caller is the DayParent entry writer 0x465f420.

**Inferred.** All names. The source is `daily.rs` of RE-004-node115-fees-day-rates with one change, described below.

**Build devices.** The date is a newtype `Day` whose `serialize` is `#[inline(never)]` and forwards to `NaiveDate`. The node has a call to the chrono function at that place because its inliner decided so; the newtype forces the same call. The harness function behind that call is therefore not the node's 343-byte function, it is bound by address only. 16 codegen units, ThinLTO, overflow checks and the module boundary of the zero test are carried over from the earlier packet.

## What is compared

Length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: constants by content, jump tables entry by entry, panic locations by file, line and column, vtables by size and alignment, calls and data by the address bound in `cases.json`.

Referenced symbols: 7 equal body; 1 different body; 1 import. "equal body" means that the harness compiles the callee too and that it equals the node function outside its fields. The others are bound by address only; their harness body is not the node's:

| Harness symbol | Node address | Registered there | Basis |
| --- | --- | --- | --- |
| `<daily::vip::Day as serde::Serialize>::serialize` | `0x46f3a10` | chrono 0.4.38 <NaiveDate as Serialize>::serialize for &mut serde_json::Serializer<&mut Vec<u8>> (CompactFormat (RE-001-node115-foundation-p07-naivedate-collect-str) | different body: 40 bytes built, 343 in the node |

## Limits

- The harness function behind 0x46f3a10 is a forwarder; the real one is registered by its own packet.
- 0x35c2420 (the rate array writer, called through 0x4667920) compiles here with four direct calls where the node calls through the GOT. It is registered by another packet and not claimed here.
- A compiled body can fit several element types; the types are an example that compiles to these bytes.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, without network access:

```sh
python3 -B research/work-items/RE-004-node115-fees-day-rates-third/verify.py --rebuild --controls
(cd research/work-items/RE-004-node115-fees-day-rates-third && sha256sum -c MANIFEST.sha256)
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the first command.
