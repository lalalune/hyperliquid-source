# RE-009 #3910 · Slot write tree search at 0x35bfa90

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 783c219106. What is the ordering and node layout selected
inside the write reached from the [slot update](../RE-009-i3923-abci-lthash-update/README.md)?

## Evidence

ELF virtual addresses with exclusive ends. The call at 0x3c28a6b
reaches 0x3d49270..0x3d49a55. At 0x3d492dc variant one enables a
lookup. A non-null root at +8 supplies rsi, the height at +16 supplies
rdx and rcx points to a stack copy of the key. At 0x3d49330,
e8 5b 67 87 ff calls 0x35bfa90..0x35bfc15. The result tag at
rsp+0xe0 selects the next branch at 0x3d49345. This is the only E8
rel32 candidate to that entry across .text and is on a decoded
instruction boundary. The same caller reaches 0x3704210 and the
registered DB write 0x3d5eba0. The owner inventory gave the helper
no source owner. This chain motivates a storage allocation under
the rust-alloc dependency.

* 0x35bfaa7 computes key+32. At 0x35bfac9 the only RIP operand
  loads rbp from the memcmp slot 0x64dfb50. 0x35bfb0e sets length
  20 before call rbp at 0x35bfb19. Equal addresses reach
  0x35bfb2b..0x35bfb61, subtracting four low-to-high limbs with
  borrow and reducing the difference before ordering unequal slots.
* The node length at +0x322 is a u16. The first address lies at
  +0xd8 and advances by 56, so the first key starts at +0xb8.
  At 0x35bfbb7 the descent uses +0x328 plus eight times the index.
  Equality returns tag zero, and a miss at height zero returns one.
  Both carry the node pointer, height and index at +8, +16 and +24.

## Implementation and comparison

[tree.rs](tree.rs) uses the standard BTreeMap, derived ordering and
the locked ruint 1.20.0 from the [search key probe](../RE-002-node115-btree-search-keys/README.md).
The field order in memory differs from comparison order.
Two u64s witness the value layout. The value semantics remain unknown.
The [store decision probe](../RE-009-i3923-abci-lthash-stores/README.md)
at b3b45d7295 uses a compatible 16-byte Progress but derives order
on a limb array followed by the address. The limbs-first control
reproduces those offsets in the outlined probe and gives only 352 bytes
with memcmp at relocation offset 109. No aligned score for that control.
The observed address-first comparison matters even when the offsets agree.

A second build uses that store probe with Slot changed to address
then U256, updating the field accesses for encoding and the offset
assertion. The 16-CGU build has three outlined searches. Following
the PLT32 at +193 of slot selects the same 389 compiler bytes and
memcmp relocation as the isolated tree, now with the actual Progress
probe type. The call at +192 also agrees in relative position with
0x3d49330. The caller still measures 1917 vs 2021 bytes. Its raw object
bytes, relocation list and exception records are retained without
alignment or credit. The store contracts remain unresolved.

[census.py](census.py) checks the full Rust STT_FUNC and FDE at
0xdddf14. CIE and CFI agree. There is no LSDA. [bodies.bin](bodies.bin)
holds the raw compiler body. [census.json](census.json) records both
FDEs, the masked field, caller hashes and a wide-value build.
One relocation-qualified window and zero raw-equal windows.
386/389 bytes agree raw. The sole R_X86_64_GOTPCREL field starts at
+60 with addend -4. Placing S+A-P gives the exact target. All 385
unmasked bytes agree and only one indexed FDE matches under the mask.
A 24-byte value still gives 389 bytes but changes 20 unmasked positions,
including the length, address and child offsets. Without ThinLTO
the 16-byte value build gave 356 bytes. The compiler input is sufficient
for this function and does not uniquely identify the original build.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU ar and nm 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh) checks the
prior lock and uses opt-level 3, overflow checks, ThinLTO, one codegen
unit (16 for the store) and inline threshold 130. Only the independent tests execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-slot-tree
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-btree-search-keys/Cargo.toml
for i in e f; do
    bash "$p/build.sh" work/tr30$i
    python3 -B "$p/census.py" work/tr30$i >work/treereplay30$i.log
    cmp "$p/offline.log" work/treereplay30$i.log
done
```

Two builds replayed [offline.log](offline.log). Each passed two tests
covering empty and multi-level trees, address precedence, three limb
boundaries, gaps, duplicate insertion, mutation and removal. The
comparator rejects a low-bit change in every object byte, wrong
lengths, shifted target and changed binding. Initial recording used
--write, registration --register then make catalogue.

## Limits

No credit for callers or alternate builds. The memcmp implementation,
runtime binding, dynamic entry paths, global data and the full storage
denominator remain open. No vtable was observed in the search. No gate
change. Next recover the nonempty write path at 0x3d49419 into 0x3704210.
