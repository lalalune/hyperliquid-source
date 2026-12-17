# RE-002 · Two Serde JSON authorization list readers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question in #3929 is why the two 546-byte HSE1 Vec visitors for
EVM authorization lists had two literal differences each.

## Observation

The direct call in each sequence reader has its operand at +194.
The visited sequence carries an identical 23-byte type name and two
distinct copies of the six-key Serde table. The ELF relative references
point to `chainId`, `address`, `nonce`, `yParity`, `r`, `s`, in that order.

| HSE1 index | Sequence caller | Visitor | Key table | Element | Raw before → after |
|---:|---:|---:|---:|---:|---:|
| 1045 | 0x1e31470 | 0x267ffd0 | 0x642e240 | 0x1efca80 | 512 → 514 |
| 1465 | 0x3fc63d0 | 0x38a3fd0 | 0x648d9d8 | 0x401f5f0 | 514 → 516 |

The [wire decoder](../RE-011-alt-evm-decoders/README.md) identifies
the six fields of `SignedAuthorizationWire`. The [probe](authorization.rs)
instantiates this structure with Alloy types and a quantity nonce. The
compiler emits 23 instead of 5 at +254 and 6 instead of 2 at +260.
Those four changes across the previous candidates agree with #115.
Both rustc outputs preserve the eight zero operands of the unlinked function.
The [comparison](comparison.json) records every difference, original
compiler digest, native addresses, peer audit and all 53 equal-size trials.

## Distinct references and limits

Each element reader has 14 diagnostic references and 12 typed direct
calls, including the uint256 reads, `FixedBytes<20>`, nonce and u8 parity.
The second reader has a 55-byte length difference reflected in its later
call sites. The 514-byte first caller and the 4,312-byte first element
reader agree outside relocation fields with the typed rebuild. Their
565-byte and 4,367-byte counterparts remain unequal to this build.
The two sequence steps agree outside displacements. The grow call,
deallocations and unwind import have the same destinations across copies.

The recovered dependency is the generic serde_core 1.0.229 visitor.
The shared source does not imply identical linked callees. The element
type is a first-party projection and no caller, child or helper gets
credit here. Alloy primitives 1.7.3, ruint 1.21.1 and serde_json 1.0.157
are locked probe inputs. The successful outer comparisons do not establish
the precise dependency versions used by the node.

## Evidence

Change types: non-ui

Proof of change: [build.sh](build.sh) uses the existing offline
[Alloy harness](../RE-002-node115-deps-wave-alloy-serde/) and only
instantiates the extra reader. Two Rust 1.95.0 ThinLTO builds produced
349 identical ELF object hashes. The final linker is disabled. The
[verifier](rebuild.py) reads #115 as data and checks the entire FDE,
STT_FUNC, destination types and prior HSE1 records independently.

Test results: 1,030/1,092 raw, 1,028/1,028 outside the 16 compiler
references. Neither body is fully raw equal. The controls reject changes
to every literal position, 16 field omissions, 16 wrong destinations and
four shifted starts. No relocation bytes are placed.

Runtime logs: [offline.log](offline.log). Replay with Rust 1.95.0,
Python 3 with Capstone 5 and GNU c++filt from the repository root.

```sh
bash research/work-items/RE-002-node115-serde-authorization-visitors/build.sh
```

