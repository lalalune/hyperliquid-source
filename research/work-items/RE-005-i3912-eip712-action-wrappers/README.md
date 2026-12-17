# RE-005 · #3912 · EIP-712 action digests across the full chain ID width

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6290075a9c575adbf379826672ad156710492c1a`. Addresses are ELF
virtual addresses. This packet checks 20 pairs of direct and multisig
actions from their type builders through the final digest, including the
exception tables for all 120 functions. The follow-up at base
`b120053efb5c2d44684884e926d62db0dc5e0caa` registers 20 fixed-layout
methods under the ethers-core dependency.

## Findings

[The previous digest comparison](../RE-005-i3912-eip712-encode-digests/README.md)
tested chain ID 42161. Each of the 40 wrappers preserves all four limbs
of the U256 in the cases tested here. [samples.py](samples.py) supplies
zero, one, 42161, both sides of the 64-bit boundary, the top bit alone,
the maximum U256 and a distinct-byte pattern. It writes the input limbs
in little-endian order. The typed-data domain uses the 32-byte big-endian
representation. Every final preimage in static replay agrees with an
independently constructed 66-byte value. All 320 digest results are distinct.

| Chain ID offset | Wrapper bytes | Functions |
| --- | ---: | ---: |
| 0 | 870 | 20 |
| 0x18, 0x30 or 0x48 | 875 | 16 |
| 0x90 | 881 | 2 |
| 0x80 | 911 | 2 |

For example, the ConvertToMultiSigUser payload wrapper at `0x4431d20`
reads the chain ID at +0x18. It calls the separator through `0x64e2178`,
the struct hash at `0x442baa0` through `0x64ea9b8`, then hashes the
two-byte prefix `19 01`, domain separator and struct hash. The domain
name references resolve to `0x7d2fe5` and `0x7d2fef`. The name is
HyperliquidSignTransaction, the version is 1 and the verifying contract
is zero. The corresponding direct wrapper is at `0x442e2a0`.

## Independent build and previous evidence

[verify_wrappers.py](verify_wrappers.py) instantiates the Rust action
types and fixtures from [struct hash fields](../RE-005-i3912-eip712-struct-hash-fields/README.md)
with one change to both SendToEvmWithData types. It consumes the data
clone using the published ethers-core Tokenizable::into_token method.
The earlier statement-temporary expression produced 3,091 and 2,847
bytes. The trait call gives the same 2,964 and 2,746 bytes as the
[by-value helper](../RE-005-i3912-eip712-struct-hash-bytes/README.md).
Both realizations release the Bytes clone before the field encoder.
The original source spelling remains unknown.

[joint.py](joint.py) checks that the same two builds used for the 320
digests reproduce the prior raw bodies and relocation maps of all
[type builders](../RE-005-i3912-eip712-type-builders/README.md),
[initial struct hashes](../RE-005-i3912-eip712-struct-hashes/README.md),
the ten later struct hashes and all 40 default ethers-core digest
methods. The checker reads the exception data pointer from each FDE and
compares the corresponding Rust exception table with node #115.
For the 20 multisig cases, it checks the wrapper hashes reached by the
[recovery calls](../RE-010-i3912-payload-recovery/README.md).

## Fixed-layout call targets

The [sibling audit](../RE-001-node115-upper-twins/README.md) removed
credit based on borrowing a different function's body. For the 20 methods
with the chain ID at offset zero, rustc emits identical unplaced bytes
but 20 distinct symbols and typed struct-hash references. For example,
the CWithdraw payload at `0x442f740` calls `0x43ce420` through its own
slot. That function uses the type builder at `0x43cea10`. Substituting
each of the other 19 relocation maps per method fails all 380 comparisons.
Every difference lies within the four-byte operand at +0x13b.

Each registry entry uses its own 870-byte span of the
[earlier Rust build](../RE-005-i3912-eip712-encode-digests/rebuilt.bin)
and the corresponding typed call from the repeat builds here. The 20
spans agree on 15,766 of 17,400 raw bytes, including all 15,720 bytes
outside 420 operand fields. After placement every byte matches, along
with 1,040 exception-table bytes checked separately. The other 20
methods already have their own entries. These counts are subsets of
the 120 functions below.

## Evidence

Change types: non-ui

Test results: Linux x86-64 at the base above plus this packet, rustc
1.95.0 and LLVM 22.1.2. Two builds agree with all 320 offline cases.
For the 120 existing functions, 125,953 of 140,078 bytes match raw.
All 125,302 bytes outside the 3,694 recorded four-byte relocation fields
match. Placing the recorded operands yields 140,078 matching bytes.
All 10,828 exception-table bytes match and their individual bit-flip
controls fail comparison. For the 40 final digest functions the verifier
also rejects 31,624 instruction mutations, 840 shifted bindings and
40 truncations.

Runtime logs: [offline comparison](validation.txt), [digest vectors](digests.txt)
and [address chains, body hashes and exception bytes](records.json).
The vectors list the builder address and digest, grouped by chain ID in
the order recorded in the JSON. The five linked packets retain the raw
code and operand maps. Reproduce from the root with cached SV1 dependencies.

```sh
d=research/work-items/RE-005-i3912-eip712-action-wrappers
uv run --offline --with pyelftools==0.33 python -B "$d/verify_wrappers.py" > work/wrappers-115.log
cmp work/wrappers-115.log "$d/validation.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The offline interpreter models allocation, copies and Keccak operations.
The cases use synthetic fields and vary only the domain chain ID. No
captured executable ran. These comparisons do not establish complete
helper or exception-runtime behavior, full action-wire identity or
whole-node equivalence. A remaining check is to connect the signer
entry and digest paths with the same inputs across their error exits.
