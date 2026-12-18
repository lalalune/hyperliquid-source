# RE-008 #3928 · Proposal key reader from the CStaking maps

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 80ec0ff75d. Staking caller, shared rmp-serde dependency.
Can a named H256 reproduce the reader left open by
[the proposal map comparison](../RE-001-node115-proposal-map-27fdf10/)?

## Evidence

All coordinates are ELF VAs. The verifier checks each caller FDE and
decoded E8 in order. census.json preserves the instruction bytes and
half-open bounds. The last two call sites pass 8 in ecx and the same
L1TxHash literal at 0x459370 in rdx. The two map visitors reach the
same reader shape through distinct link units.

| CStaking site | Map dispatch site | Key site | Reader [start,end) | FDE | Raw |
|---|---|---|---|---|---:|
| 0x182b92f | 0x1c01055 | 0x27cb292 | 0x17c73a0..0x17c76ef | 0xcd24e4 | 829/847 |
| 0x2fb1595 | 0x322d985 | 0x3764ce2 | 0x2f52fa0..0x2f532ef | 0xda7b78 | 828/847 |

Each reader checks name length 10 at +0xd before testing for the
rmp-serde extension name. The supplied length 8 takes the ordinary
path. Both +0x54 and +0x2b0 store length 32. The compiler emits the
same unlinked bytes for AbciDigest and a different 821-byte reader
for Address over H160. The caller identifies the proposal use.
The match alone cannot determine the original Rust type.

## Implementation and comparison

probe.rs derives Deserialize for a named H256 and keeps several
MessagePack contexts. build.sh selects the actual packages from
[src/node115-risk-outcome-rmp](../../../src/node115-risk-outcome-rmp/)
with its existing Cargo.lock (SHA-256
`7180922b58065b40af18735596b9aa4266b81d8093c5768bce8115d62fe081a7`).
It uses primitive-types 0.12.2, impl-serde 0.4.0, serde 1.0.229,
rmp-serde 1.3.0 and tikv-jemallocator 0.6.0. This is a compilation
probe. No claim about the original Cargo graph or allocator selection.

Two builds agree on the complete post-ThinLTO STT_FUNC. In both
comparisons all 827 bytes outside the five object relocations agree.
Each field has width four and addend -4. Writing destination plus
addend minus field VA gives 847/847 bytes, with no remaining mask.

| Offset and relocation | First destination | Second destination | Check |
|---|---|---|---|
| +0x70 PLT32 | 0x1a03ff0 | 0x32e36c0 | any_inner with the length visitor |
| +0x135 and +0x171 PC32 | 0x641ccb0 | 0x64622f0 | 24-byte descriptor, RELATIVE pointer and 27-byte error string |
| +0x1a6 PC32 | 0x49eaac | 0x649b9c | 18 signed table offsets reconstructed from object relocations and checked at instruction boundaries |
| +0x2cc PLT32 | 0x26f9d30 | 0x3fbbb50 | visit_seq on ExtDeserializer |

Both 31-byte CFI tails including padding and the 24-byte CIE at
0xca6ed8 agree. Neither FDE has an LSDA. No direct vtable use was
observed. Of 51 same-length FDEs, three match outside these fields.
Only 0x17c73a0 is registered, alongside its any_inner dependency.
0x2f52fa0 is a placed control. 0x479ba60 is an unplaced hit outside
this lane. No first-party or extra twin credit.

## Reproduce

From repository root on Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33. Use fresh directories.
The probe uses release optimization, overflow checks, 16 codegen
units, v0 mangling, ThinLTO and saved objects. Final linking is
suppressed. Neither the probe nor the capture is executed.

~~~sh
p=research/work-items/RE-008-staking-proposal-key
bash "$p/build.sh" key25-1
bash "$p/build.sh" key25-2
python3 -B "$p/verify.py" work/key25-{1,2} >work/key25.log
cmp "$p/offline.log" work/key25.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x17c73a0 --stop-address=0x17c76ef artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2f52fa0 --stop-address=0x2f532ef artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate census.json and bodies.bin.
On an unregistered base run python3 -B "$p/register.py", then make
catalogue. One-byte shifts, truncation and omission of any relocation
fail. Substituting the extension callee for the ordinary one passes
masking and fails placement. A low-bit flip at each byte is rejected
after placement.

## Results and limitations

All eight fields of each 442-byte extension helper place exactly.
The CFI tails and LSDA contents agree. The register call at +0xcf
uses r14, loaded at +0x80 from 0x64df688 (0x141e080). The deallocator
slot is 0x64df4a0 (0x635de30). The memcpy slot has a GLOB_DAT record.
Vtables 0x64366f0 and 0x647afe0 contain size 24 and alignment 8 with
a method at +24 resolving to 0x26a1990 and 0x3f14650 respectively.
The 51-byte formatting methods, 291-byte byte readers and 93-byte
invalid_length bodies agree outside their own fields. These nested
operands, the actual external implementations and final dynamic
resolution remain open. No helper is separately registered here.

Both
ordinary helpers are 2077 bytes here against 2078. At +0xa5 the probe
directly calls any_num, while both targets call via GOT 0x64dff00
to 0x14b6e30. The numeric bodies differ too (909 vs 1027).
Those differences preclude recursive equality. The map callers,
wire behavior and whole-component denominator remain open. No gate
change. Next isolate the numeric reader's compilation boundary.
