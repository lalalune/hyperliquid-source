# RE-001 #3906 · Which TwapState field goes through the Time adapter?

Foundation, vendored-crates. Linux x86-64 hl-node #115 at
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static partial comparison against the repository models at 2911f2cf6a.
No execution of the node or probes. No gate change.

## Evidence

ELF virtual addresses, exclusive ends. The registered map visitor
[0x3739e40,0x373a1e5) calls 0x30a0690 at 0x3739fa9 (e8 e2 66 96 ff).
The callee spans [0x30a0690,0x30a220d), with FDE 0x11d1908. The
expected-length descriptor at 0x6464640 names a seven-element TwapState.
The map's key reader is 0x30351a0. The three signed-offset tables at
0x67cd58, 0x67d0dc and 0x67d124 agree with all 225 + 18 + 9 object
labels, including the repeated reference to the third table.

The sequence reads its third field via 0x64e2580 to 0x348e980
(u64 visitor) at +0x9d5. Its fourth field calls 0x3d4f3c0 at +0xa09.
That 17-byte adapter passes the four bytes at 0x459f78 (Time) and
tail-calls 0x2f6ca60. In the map path +0x1141 calls 0x2f6fa30 directly
with the same name. The seven missing-key sites spell u, s, t, n, e, E, S.
Specifically +0x18df references t and +0x194b references n. This
supports the field association in RE-002-node115-elf-rmp-message-readers
(types/src/message.rs), including the nested time in n.

## Implementation and comparison

The MIT probe reuses the locked RE-008-fam-a-order-decoders state model.
In a scratch copy, build.sh reverses that model's n/t names and adapts
its vendored serde derive expansion to use a non-inlined DeserializeSeed
only for the positional Time. The library reads the default config and
the second consumer requests binary explicitly. This keeps shared number
calls indirect and the positional adapter direct. These are compilation
choices. The original crate arrangement and source syntax remain unknown.

| Complete function | Bytes | Raw equal | Equal outside fields |
|---|---:|---:|---:|
| rmp-serde any_inner at 0x30a0690 | 7,037 | 6,603 | 6,593/6,593 |

One relocation-qualified placement, zero raw-identical functions.
The Perp and Spot models give identical unlinked bytes. Count once and
leave the market unresolved. The default-config instance is 7,038 bytes
and uses an indirect call at +0xa09. The swapped-key control has the same
7,037 bytes but fails data checks at +0x1771, +0x178c, +0x18df and
+0x194b. No control is registered.

bodies.bin holds the unlinked STT_FUNC. census.json records both hashes,
raw differences, all destinations and the 111 four-byte operands (65 PC32,
32 PLT32 and 14 GOTPCREL). Addends are -4 apart from +896 once and +968
twice. Recovering symbol bases from the target checks consistency only.
Dropping any operand, shifting or truncating the body, flipping an opcode
or changing a table entry fails comparison. Mutating a displacement passes
masking and fails the independent destination check against the saved
placement. The FDE length, CFI and 72-byte LSDA at 0x29d024 agree.

**The Time adapter fails recursive binding.** The probe tail-calls the
same symbol the map calls. In #115 the adapter targets a distinct 742-byte
function at 0x2f6ca60 which calls the map destination at 0x2f6ca9c.
One address assignment cannot satisfy both edges. This prevents a linked
match even though the adapter body qualifies in isolation.

15 of 23 local helper bodies qualify, including the field identifier,
schedule reader and 17-byte adapter. The four mismatches are 0x32e36c0
(2083/2078 source/target), 0x2fcac60 (1194/1184), 0x30273d0 (56/56)
and 0x2f6fa30 (2675/2548). Four sysroot calls lack a local candidate
in the selected objects. No helper credit. The checked string descriptor,
Expected table layout and formatter slot, panic line/column pairs and GOT
targets do not close all data, vtable, location path, CIE, personality,
linker or recursive helper obligations. Next isolate the map Time reader's
newtype depth at 0x2f6fa30.

## Reproduce

From the repository root on Linux x86-64 with fresh work paths, rustc
1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
The first build supplies the locked jemalloc archive. ThinLTO, four probe
codegen units, overflow checks and v0 mangling are explicit in build.sh.
The clock link shim is from RE-006-book-readers-31f1170. Compare both
builds with assertions enabled. Only crate disambiguators, anonymous
symbol hashes and LLVM suffixes are ignored between symbol lists.
The original names from the first build are retained. No such exclusions
apply to code or dispatch bytes.

~~~bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-twap-sequence
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" times85$i work/deps75$i
done
bash "$p/build.sh" twap85a work/deps75a control
python3 -B "$p/rebuild.py" work/times85{a,b} work/twap85a >work/replay85a.log
cmp "$p/offline.log" work/replay85a.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial capture adds --write to rebuild.py. Register using the same
census.py with --register and regenerate with make catalogue.
