# RE-011 #3918 | Signed transaction hash callbacks at 0x176d330 and peers

HyperEVM, Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 82968c6610 plus RE-011-evm-tx-wire-176a1f0. Can the five
vtable pairs seen through the signed wire conversion be independently
reproduced with the licensed Alloy types? This is a dependency cross-check with no new registry credit.

## Evidence

ELF VAs. The prior packet follows 0x176a1f0 through the five OnceLock
initializers. Here census.py rechecks their recorded edges against the
target tables, including the two R_X86_64_RELATIVE method slots. It pairs
them with R_X86_64_64 references in the new object by signature offset
and field position. Each table is 40 bytes with words 0, 8, 8 followed
by the two unplaced pointers. The full object and file bytes agree.
The role labels below are inferred from Rust symbol names and relocations.

| Type | Vtable | +24 shim | +32 closure | Bytes each | Signature offset | Hash destination |
| --- | --- | --- | --- | ---: | --- | --- |
| Legacy | 0x6410810 | 0x176d3c0 | 0x176cec0 | 80 | 0x90 | 0x14326a0 |
| EIP-2930 | 0x6410770 | 0x176d4a0 | 0x176cf60 | 77 | 0xa0 | 0x176f5a0 |
| EIP-1559 | 0x64106f8 | 0x176d330 | 0x176d000 | 77 | 0xb0 | 0x1769d00 |
| EIP-4844 | 0x6410798 | 0x176d410 | 0x176cf10 | 77 | 0xd0 | 0x176f0b0 |
| EIP-7702 | 0x6410838 | 0x176d4f0 | 0x176cfb0 | 77 | 0xc0 | 0x1768190 |

Each method takes the captured pointer, clears its slot, tests for null,
passes a signature reference in rdx and copies the 32-byte result from
the stack to the saved destination. Legacy zeros ecx and uses GOT slot
0x64df970. The other calls are direct. On the null arm the common
Location at 0x6410860 matches the object's 24 bytes, including line 219,
column 49. Its filename pointer resolves to 0x44e31f and the 76 bytes
match rustc's once.rs path. The unwrap_failed slot 0x64df830 resolves
to 0x1680c10. No method has an LSDA. The object and target FDEs have
equal lengths, extent and CFI bytes excluding the CIE reference and
initial PC. Both raw frames are recorded.

## Implementation and comparison

probe.rs retains Signed::into_parts for all five types and the four
typed tx_hash entrypoints. The locked harness comes from
RE-002-i3929-alloy-rlp-vendor-census, with alloy-consensus 2.1.1
(MIT OR Apache-2.0) and rustc 1.95.0. New probe and comparison code
are MIT. The harness only forces monomorphizations. Original build flags,
inlining causes and application source remain unknown.

Two build directories reproduce 10 complete STT_FUNC to FDE matches,
0 fully raw equal, 664/776 bytes raw equal, 656/656 outside 30 four-byte
relocations (addend -4). Per method these are PLT32 or Legacy GOTPCREL
for the hash, PC32 for the Location and GOTPCREL for unwrap_failed.
census.json gives exact fields, resolved destinations and hashes.
bodies.bin is compiler-produced text. Each equal unplaced pair has
two distinct target extents and two separate table xrefs. All ten intervals already have
node115-i3929-hse entries. The generic same-extent census used a
closure candidate for both members of the EIP-4844 pair. At 0x176cf10
and 0x176d410 it matches 64/65 unmasked bytes per function. Byte 30
of the LEA displacement is 0xb0 in that candidate. The concrete
TxEip4844 build recovers 0xd0 and matches 65/65 for each. The other
eight earlier candidates also match outside relocations. The check
replays their saved objects and retains the original negative results
in RE-002-i3929-harness-same-extent-census. No registry changes.

The four referenced typed tx_hash_with_type bodies are **unmatched**.
All four objects are 1225 bytes. The complete target FDEs are 1254,
1253, 1254 and 1253 bytes in type order. Their first length-call slots
resolve to 0x14301f0, 0x142dc20, 0x142b800 and 0x1428d10. The object
operands name the corresponding rlp_encoded_fields_length methods.
The type-byte stores (c6 00 followed by 01 through 04) are recorded
in both prefixes. This supports the type assignments only. No hash
window is added or truncated. Legacy has an existing comparison.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33. From repository root with
locked dependencies cached (fetch command for a cold cache only)

```sh
D=research/work-items/RE-011-evm-signed-once-176d330
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i3929-alloy-rlp-vendor-census/harness/Cargo.toml
objdump -d -Mintel --start-address=0x176cec0 --stop-address=0x176d540 artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The script runs cargo +1.95.0 rustc --release --offline --locked -j5
with -Csave-temps, ThinLTO, opt-level 3 and overflow checks. No executable
is run. Use --write to regenerate the comparison. See
offline.log for two builds, short/long, opcode, missing/duplicate relocation
and wrong-type controls. Substituting the EIP-2930 shim for EIP-1559
differs at byte 30 even with every relocation masked.

## Limits

No claim for application behavior, CIE identity, dynamic placement of
the full ELF, panic implementation or hash equivalence. No gate change.
Next isolate the U256 leading-zero sequence and allocation error branches
that differ in the four typed hashes.
