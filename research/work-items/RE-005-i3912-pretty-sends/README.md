# RE-005 #3912 · Pretty JSON SpotSend, SendAsset and SendToEvmWithData

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reconstruction against baseline 49787f070a. Does the amount field
use the same entry writer as destination and token in all three tagged arms?
The target calls the same function for all three. The type behind it
remains an inference.

## Reproduce

From the root on Linux x86-64 with Python 3, pyelftools, GNU nm,
Rust 1.95.0 and locked dependencies cached offline, in fresh directories

```sh
set -eu
p=research/work-items/RE-005-i3912-pretty-sends
for t in c d; do bash "$p/build.sh" "work/sends12$t"; done
for t in c d; do bash "$p/amount-control.sh" "work/sends12$t"; done
python3 -B "$p/census.py" --builds work/sends12c work/sends12d
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the two-build comparison to regenerate bodies.bin
and census.json. From a registry without these windows, run
`python3 -B "$p/register.py"` then `make catalogue`. No captured or
compiled ELF is executed. offline.log records the two full builds and
controls. The comparator reuses the RE-005-i3912-tagged-order-arms ELF
readers. The manifest and lockfile come from the existing
RE-010-i3912-action-serializers-rmp0814 harness. This probe uses the
locked serde_json 1.0.154 without local changes.

## Evidence

The dispatcher FDE at ELF VA 0x36aef70 supplies Action, variant, type
and tag literals and advances RDI by eight. census.json contains each
100-byte caller block, the literal addresses, call destinations, object
symbols, masks, hashes and unwind records.

| Call site | Arm and tag | Complete .text FDE | Raw | Outside RELA fields |
| --- | --- | --- | ---: | ---: |
| 0x36b0f29 | SpotSend / spotSend | [0x44d1b30, 0x44d1cb9) | 338/393 | 329/329 |
| 0x36af831 | SendAsset / sendAsset | [0x44b19c0, 0x44b1bdc) | 463/540 | 452/452 |
| 0x36af6f6 | SendToEvmWithData / sendToEvmWithData | [0x44cb110, 0x44cb363) | 512/595 | 499/499 |

SpotSend passes signatureChainId, hyperliquidChain, destination, token,
amount and time at payload offsets 0x48, 0x70, 0, 0x18, 0x30 and 0x68.
SendAsset passes signatureChainId, hyperliquidChain, destination,
sourceDex, destinationDex, token, amount, fromSubAccount and nonce at
0x90, 0xb8, 0, 0x18, 0x30, 0x48, 0x60, 0x78 and 0xb0. Each contiguous
group of 24-byte slots calls 0x4647370. The final fields call 0x4649af0.

SendToEvmWithData passes signatureChainId, hyperliquidChain, token,
amount, sourceDex, destinationRecipient, addressEncoding, destinationChainId,
gasLimit, data and nonce at 0x80, 0xb5, 0, 0x18, 0x30, 0x48, 0xb4, 0xb0,
0xa0, 0x60 and 0xa8. The names addressEncoding and data occur one call
deeper. The comparator verifies the key references and calls to 0x4713ba0
in the helper FDEs at 0x44f4cb0 and 0x44f3ee0.

## Implementation and comparison

driver.rs uses the repository's Chain, U256, Text and Nonce types in three
local payloads. Companion variants provide compiler context only.
Unvalidated<EvmBytes> models the data slot. Reusing Units and ChainId
in a companion keeps their entry writers shared. Removing the Companion
variant in an exploratory build produced 553 bytes with two additional
outlined field calls. The
independent builds at opt-level 3 with overflow checks, ThinLTO, 16 codegen
units and LLVM inline threshold 125 reproduce identical bodies and census.
Changing only SpotSend and SendAsset to the separate Amount newtype
shortens them by 23 bytes to 370 and 517, leaving the EVM arm at 595.
Threshold 175 with Text yields 492, 639 and 694. These controls demonstrate
sensitivity to monomorphization and inlining. Neither identifies the
original Rust type uniquely.

Both unlinked and linked bodies agree outside 16, 22 and 24 four-byte ELF
RELA fields respectively (PC32, PLT32 or GOTPCREL, addend -4). All three CIEs
and FDE lengths, ranges and programs agree after excluding CIE distance
and initial PC. No arm has an LSDA. Each one-byte truncation fails.
Flipping one bit per byte fails outside the mask and changes the decoded
destination inside it. No raw-equal function.

## Results and limitations

Five helper lengths differ in all three arms. Compiled/target sizes are 513/784
for serialize_struct and 598/253, 484/334, 491/307 and 470/142 for the
four common entry functions. The EVM arm adds two field helpers (both
55/201), destinationChainId (484/151) and gasLimit (470/258). Two distinct
compiled gasLimit and nonce object symbols resolve to one linked address.
The node calls different functions at 0x4648c20 and 0x4649af0. This alias
prevents call-target equivalence and is asserted in census.py.

The end helper at 0x44f4f10 agrees outside relocations
over 330 bytes. Its compiled FDE is four bytes longer with four extra
trailing zero bytes. The syntax error call through slot 0x64e0b08 resolves
to 0x5c54800 and matches over 121 bytes outside relocations. Its unwind
and LSDA remain open. No vtable call observed in these arms. No downstream
closure, final placement, helper credit, whole-component or gate claim.
Next check whether the 307-byte shared text entry outlines key formatting
and inlines value formatting.
