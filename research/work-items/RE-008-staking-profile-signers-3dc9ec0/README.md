# RE-008 #3928 · Which addresses enter the active set during restore?

Staking, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Static comparison only. Addresses are ELF VAs with
exclusive ends. Subtract 0x1000 for file offsets in these text ranges.

## Observations

The restore routine [0x3c374e0,0x3c377a2) reads the map at +0xd0 and
calls [0x451d9a0,0x451db49) at 0x3c375d0. Another caller at 0x24b7832
uses the same destination, as seen in the [owner tree trace](../RE-008-node115-part-consensus-07-proof/).
At 0x451d9ea the set constructor calls [0x3dc9ec0,0x3dca231), FDE
0x126d938. Restore later passes this set to the [removal collector](../RE-008-staking-restore-collect-3d6eee0/)
at 0x3c3765f.

* Iterator tag 2 selects the two ring slices. The first loop advances
  by 112 at 0x3dc9f0b and takes the value at row +24. Both tree calls
  at 0x3dc9f23 and 0x3dca103 use 0x37c8560. RAX supplies the key
  pointer and RDX the value pointer.
* The loads at 0x3dc9f3a and 0x3dc9f44 copy four bytes at RDX+76
  and sixteen at RDX+60. The loop repeats those loads at 0x3dca11a
  and 0x3dca124. The 20-byte tree ordering key is never copied here.
* First-step exhaustion writes (0,1,0) at 0x3dca1cc. The nonempty
  path computes a capacity of at least four from the remaining count
  plus one, with saturation, and checks the 20-byte product before
  allocating. The full-buffer branch recomputes the hint and calls
  reserve at 0x3dca081. The unwind tail frees a partial allocation.

## Interpretation and comparison

The [Rust probe](probe.rs) interprets the copied field as the active
signer, following the [profile lookup](../RE-008-staking-signer-rows-3dbfff0/).
Each profile contributes one address in iteration order. Repeated signers
survive this vector stage and collapse in the set. The same-build set
caller and its actual Vec relocation now connect the two operations.
The map, allocator and iterator models adapt the MIT unit-expiry packet.
An upstream set constructor shares the stable sort and two reserve users
keep growth out of line. The build uses std directly with no Cargo graph.

| Complete FDE | Equal raw positions | Equal after placement | Fields |
| --- | ---: | ---: | ---: |
| 0x3dc9ec0 signer projection | 850 | 881 | 8 |
| 0x451d9a0 set construction | 389 | 425 | 9 |
| 0x43bd910 reserve | 130 | 142 | 3 |
| 0x436ebb0 short sort | 234 | 238 | 1 |

Only the first row adds a window. Its inlined staking projection selects
the signer at both sites. The shared caller and existing helpers get no
new credit. [census.json](census.json) retains raw and placed sections,
compiler fields, hashes, slots, CIE, FDE and LSDA. [bodies.bin](bodies.bin)
is the unplaced compiler output. Each field uses S+A-P with addend -4,
target slot for GOTPCREL and direct destination for PLT32. No other
normalization. The projection has four of each. The checker validates
the personality, FDE and LSDA links separately from the CFI program.
The object has four extra trailing CFI zero bytes. The 24 LSDA bytes
at 0x30db24 agree. No vtable calls or literal data references in this
collector. The verifier checks all referenced GOT slots in the four
matches and the resume PLT import.

## Controls and limits

Two builds agree. Every matched body rejects short and long inputs,
individual bit-zero flips and each shifted call or slot. Only one complete
FDE agrees outside the eight fields. Moving the signer from +60 to +56
preserves stride and all 881 bytes of length but changes four non-field
bytes at +0x7c, +0x87, +0x25c and +0x267. The 120 authored cases cover
tree and wrapped ring inputs, repeated signers, different owner keys,
empty, growth, sort and 64/65 boundaries, both retirement layouts and
idempotent removal. Only the separate system-allocator test runs.

Four additional comparisons remain open, source/target bytes as follows.
Tree step 0x37c8560 is 508/540, finish_grow 0x43bd550 is 349/233,
bulk_push 0x3595c90 is 1360/1713 and restore 0x3c374e0 is 726/706.
Opaque state fields, the LazyLock initializer, retired values, the second
collector in this build, transitive helpers, allocation, unwinding runtime,
long sort, original crate boundaries and integrated layout remain open.
No gate change. Next isolate the repeated empty check after LazyLock
initialization in the restore build.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc
1.95.0 (59807616e). The [verifier](compare.py) imports the reward-rows
ELF and compile helpers. ThinLTO, 16 downstream units, import limit 50,
opt-level 3, overflow checks, PIC, saved objects and disabled linker.
Exact arguments in census.json. Use --write to refresh comparison files.

```sh
p=research/work-items/RE-008-staking-profile-signers-3dc9ec0
mkdir -p work
python3 -B "$p/compare.py" > work/profile-signers.log
cmp "$p/offline.log" work/profile-signers.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3dc9ec0 --stop-address=0x3dca231 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x451d9a0 --stop-address=0x451db49 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c374e0 --stop-address=0x3c377a2 artifacts/node/115/hl-node
```
