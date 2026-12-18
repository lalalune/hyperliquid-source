# RE-011 #3918 | Legacy and EIP-1559 writers at 0x44ec9f0 and 0x44ed300

Component evm, Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e1809c5c0c plus the tx-collect and reth-inner packets. Can the two
unregistered payloads of TransactionSignedWire be compiled from the
family B field observations in evm-tx-rmp-struct-serializers-115?

## Evidence

All coordinates are ELF VAs. The dispatch at 0x44f18f0 sends the payload
at +16 through one of five arms. A scan for E8 rel32 calls into each
measured FDE finds just the following sites. The other three payloads
(0x44ed9b0, 0x44ee450, 0x44eeb50) already have Alloy comparisons in
deps-wave-3929. Neither those nor the family A windows are registered here.

| Key | Call | Full FDE [start,end) | Raw equal | Equal outside relocation fields | PLT32 | PC32 |
|---|---|---|---:|---:|---:|---:|
| Legacy | 0x44f1a34 | 0x44ec9f0..0x44ecc4c | 524/604 | 520/520 | 14 | 7 |
| Eip1559 | 0x44f1adc | 0x44ed300..0x44ed5a1 | 589/673 | 581/581 | 16 | 7 |

Legacy compares the first word with 1 at 0x44eca0e and subtracts the
borrow from 7. The map (writer +11 set) or array therefore has six
entries for zero, seven otherwise. At 0x44eca64 it checks the full word
again and skips chainId on zero. The remaining fields are nonce (+0x60),
gasPrice (+0x30), gas (+0x68), to (+0x70), value (+0x40), input (+0x10).
EIP-1559 passes 9 in both branches. It copies chainId, nonce and gas
from +0x60, +0x68 and +0x70, then two fees at +0x40 and +0x50. The
remaining calls take to (+0x90), value (+0), access list (+0x78) and
input (+0x20). The two fees are each copied to rsp+0x18 using movups.
The small writer returns tag 2 on success. Nested writes use
0x8000000000000004. Both bodies propagate the first error.

## Implementation and comparison

wire.rs is independent MIT Rust using the tx-collect layout harness,
rmp 0.8.15 and rmp-serde 1.3.0. The Legacy row models a raw two-word
option slot. The EIP-1559 row reuses TxEip1559Wire. Limb arrays model
the observed quantity copies. These type and field names are inferences.
The helpers are unresolved Rust call boundaries. No runtime code is linked.

Two builds per symbol match. Zero raw-equal bodies and two relocation-
qualified bodies. The 44 disjoint four-byte fields all have addend -4.
census.json retains every object symbol, offset, literal and decoded
binding. All 30 direct calls reach FDE starts, their roles agree with
roles.tsv and fields.tsv, and the 14 literal references agree. The
symbol-to-address map is one-to-one across both bodies. The two 60-byte
FDEs agree except for CIE references and initial PCs. Neither has LSDA.
bodies.bin concatenates the untouched STT_FUNC bytes.

## Reproduce

From root on Linux x86-64, Python 3.12, pyelftools 0.33, rustc and cargo
1.95.0 with the same cached dependencies as RE-011-evm-reth-inner-44eeea0.
census.py runs the two locked harness builds offline and uses the parent
compile_writer flags (edition 2021, object only, opt-level 3, overflow
checks, 16 codegen units, ThinLTO). No captured code runs.

```sh
D=research/work-items/RE-011-evm-reth-payload-44ec9f0
objdump -d -Mintel --start-address=0x44ec9f0 --stop-address=0x44ecc4c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x44ed300 --stop-address=0x44ed5a1 artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

offline.log retains short, long, opcode, missing and duplicate relocation
controls for both. A gaz key compiles to the same nonrelocation text
but fails the data comparison. Changing 9 to 8 alters offsets 43 and 94.
An Option<u64> chain slot produces 597 bytes instead of 604. Use
--write --register and make catalogue to regenerate.

## Limits

No inference about invalid tags, source provenance of the original
payload types, helper bodies, CIEs, linked placement, vtables or runtime
behavior. No identity or other gate change. Next measure the keyed input
and access-list writers at 0x44f76c0 and 0x44f7bb0.
