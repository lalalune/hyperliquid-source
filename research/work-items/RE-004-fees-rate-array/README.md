# RE-004 #3913 — Four fee rates in the pretty JSON writer

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference bfa05262caca5a9811e4c782c7dde827524305e7, the local
eight-packet version of RE-004-fees-day-pretty. Its committed daily.rs and
census.json are the input. Static analysis only. One new dependency
window, zero raw-equal functions, one relocation-qualified function,
no progress gate request.

## Observation

0x507807a in the 169-byte entry at 0x5078020 calls the complete .text
FDE 0x543c650..0x543ce40 (ELF VAs). This is the only direct E8 caller
found in .text. The earlier day comparison bound its destination but had
a 553-byte callee. The new build selects the callee via the PLT32 at
entry offset 91 and requires the entire caller object to retain its
original hash. The same caller passes a stack copy of the four rates.

The 2,032-byte body writes an opening bracket and unrolls the four values.
The first magnitude compares below 0x7ff0000000000000 at 0x543c74c,
the other three at most 0x7fefffffffffffff (constants at 0x543c87c,
0x543c9ac and 0x543cadc). Both admit the largest finite magnitude and
exclude infinity and NaNs. The nonfinite branch writes null. The finite
branches use the same external f64 formatter. The four operand offsets
are 311, 615, 919 and 1223.

## Implementation and controls

The array variant of the MIT daily.rs converts each indexed lane into
a four-element array in FeeRateMapSerde. This is an inference about the
lowering. The original source and flags remain unknown. build.sh generates
the variant under work/fees-day-pretty and keeps the serializer-first
helper boundary. Two independent target directories, rustc 1.95.0
(59807616e), optimization level 3, overflow checks, 16 CGUs, default
local LTO, inline threshold 180. The same offline locked Cargo dependency
build as RE-004-fees-day-pretty supplies serde 1.0.229, serde_json
1.0.154 with raw_value, chrono 0.4.38 and tikv-jemallocator 0.6.0.

* Increasing the threshold to 400 preserves the array writer. The tuple
  under the same settings gives 2,038 bytes with different indentation
  loads and finite tests. Copying the array whole preserves the writer
  but changes 13 bytes in the caller's two 16-byte loads and stores.
  census.json preserves both negative bodies.
* Both builds agree. 1,912/2,032 raw bytes equal. The verifier resolves
  only the 35 emitted four-byte fields with addend -4. Twenty PLT32
  calls reach 0x5963a10. Nine GOTPCREL operands use the memcpy GLOB_DAT
  at 0x64df508. Four use 0x64e13d0 RELATIVE to 0x5d0e4c0, consistent
  with RE-002-node115-serde-json-zmij-link. One uses 0x64df520 RELATIVE
  to 0x1681da0. The PC32 at +2022 resolves to 0x64ab5e8. Both Location
  records name serde_json/src/ser.rs with line 1979, column 9, allowing
  for the vendor directory suffix. The FDE matches outside the CIE and
  initial PC references, including its CFI program. The 24-byte CIE agrees.
* The replay rejects one low-bit change at each of 2,032 target positions.
  The inherited three Rust tests cover layout, omission, ordering, signed
  zero, subnormal and nonfinite inputs. They exercise the model only.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7. Run from the repository root.
Only source-built tests execute. To refresh raw evidence use
`python3 "$p/census.py" --write` after building.

```sh
p=research/work-items/RE-004-fees-rate-array
bash "$p/build.sh"
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Copies at 0x2701e20 and 0x35c2420 have different reserve destinations.
Neither they nor the previously compared 0x5078020 receive additional
credit. This comparison establishes no additional callee bodies, indirect
callers, vtables, path prefixes or whole-image placement. Next test the
same array lowering in the two unequal outer day serializers.
