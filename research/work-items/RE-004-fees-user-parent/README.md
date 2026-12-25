# RE-004 #3913 Fee state writer at 0x3c1dc70

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3c3bec5475. Does the DayParent model also explain the caller
of the 0x419fe50 FeeRateMapSerde writer that uses direct f64 calls?

## Evidence

Change types: non-ui

Proof of change: [Raw object bytes](bodies.bin), [target bytes, ELF fields,
CIE/FDE and control](census.json), [comparison output](offline.log).

The target FDE at VA 0xe51650 spans [0x3c1dc70,0x3c1df4e). The direct call
scan finds one caller, [0x3c1bd60,0x3c1c2c5), passing r13+8 as the second
argument at the call site 0x3c1bf0b. The callee reads four binary64 values
at offsets 0 through 24, then two scalars at +0x20 and +0x70. It tests
the dword at +0x68 for zero and passes +0x28 to 0x3c1b380 when present.
Serializer byte +0xb selects map or array headers and gates keys. Five
RIP-relative references resolve to the actual object literals and target
bytes for r, FeeRateMapSerde, b, t and s in that order.

The [independent Rust DayParent model](../RE-004-node115-fee-day-rates-parent-rmp/harness/src/main.rs)
uses all-zero omission for r, scalar zero omission for b and s and
Option omission for t. The comparisons treat either signed zero as zero
and unordered values as nonzero. These keys and omission rules are supported
by code generation. The original type names and economic meaning remain
inferred. No captured executable was run.

## Implementation and comparison

The [build](build.sh) stages the model in the library of the locked
[token-info harness](../RE-004-node115-token-info-writers/harness/), retaining
its allocator in the binary. It adds an inline hint to write_f64 in a scratch
copy of rmp 0.8.14. Two separate target directories produce the same
post-ThinLTO DayParent STT_FUNC, helper records and unwind comparison.
Forcing serialize_f64 out of line in scratch rmp-serde 1.3.0 gives a
736-byte control with two GOTPCREL operands at +463 and +613 instead of
the two PLT32 operands at +462 and +611 (decimal).

683/734 raw bytes agree, including 674/674 outside ten PLT32 and five PC32
four-byte fields. Each object addend is -4. Placing each symbol at the
recorded address gives 734/734. The check compares the CIE and FDE length,
range and instructions separately from the CIE pointer and initial PC.
No second FDE start has this shape under the same mask. Both one-byte
boundary shifts, every individual destination shifted by one and all
5,872 single-bit changes fail the placed comparison.

| Direct callee | Local build / ELF bytes | Result |
|---|---:|---|
| 0x3d4f6d0 map header | 713/713 | placed |
| 0x3d50270 array header | 713/713 | placed |
| 0x41c6110 string | 1270/1270 | placed |
| 0x4199450 scalar | 486/486 | placed |
| 0x419fe50 newtype | 769/1314 | separate [array build](../RE-004-fees-inline-rate-array/) placed |
| 0x3c1b380 nested rates | 749/750 | separate [DayRates build](../RE-004-node115-fee-day-rates-rmp/) placed using the existing differing-callees record |

The four local matches also have matching unwind programs. These include
the array header that emitted 735 bytes in the separate array build.
The two other local extents remain mismatches. No helper or copy receives
new credit. The first-party parent has no indirect call or vtable operand.
Transitive allocation, memcpy slot binding, concrete type identity, a common
link of all six callees and whole-ELF equivalence remain open. No gate
change. Next check the enclosing writer at 0x3c1bd60.

## Reproduce

Run at repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), Capstone 5.0.7 and pyelftools 0.33. The offline release build
uses 16 codegen units, opt-level 3, overflow checks, ThinLTO, import limit
100 and saved temporaries under work/fees-parent-inline/day.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-parent
bash "$p/build.sh"
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_fee_day_parent_owned_rmp_115.py tests/test_fee_day_rates_parent_rmp_115.py tests/test_fee_day_rates_rmp_115.py tests/test_fee_vip_fees_rmp_115.py tests/test_fees_a_rate_map_115.py
objdump -d -Mintel --start-address=0x3c1dc70 --stop-address=0x3c1df4e artifacts/node/115/hl-node
```

Regenerate the packet with `python3 -B "$p/census.py" --write`, review
the manifest and use `python3 -B "$p/register.py"` followed by
`make catalogue` for registry changes.
