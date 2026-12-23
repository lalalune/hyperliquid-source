# RE-002 #3929. Rust callbacks in the Alloy trie maps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Rust probe](src/lib.rs) retains the real ProofNodes insert and
HashBuilder add_leaf paths from alloy-trie 0.9.5. In this build
hashbrown 0.17.2 emits two RawTable reserve_rehash specializations.
Each takes the address of a core FnOnce callback for dropping a table
entry during rehashing. The [compiler sections](bodies.bin) contain
one copy of each callback before linking, 43 bytes in all.

| Parent | LEA instruction | Entry stride | Callback | Raw equal | Arc::drop_slow |
| --- | --- | --- | --- | --- | --- |
| 0x14536c0 | 0x1453a85 | 72 | 0x1453580 | 22/22 | n/a |
| 0x1434c70 | 0x1435045 | 88 | 0x1434b30 | 17/21 | 0x1437150 |
| 0x14476c0 | 0x1447a95 | 88 | 0x1447580 | 17/21 | 0x144d6b0 |

The [comparison](compare.py) checks each complete parent against
a compiler function and follows its PC32 operand to the callback.
The next two stores save the pointer and stride. Both entry sizes
are independently checked by Rust at compile time.

The 72-byte map combines Nibbles and Bytes. The cleanup loads the
drop method through the vtable and passes the data, pointer and
length arguments. Exactly one of the 60 22-byte text FDEs matches,
without any mask. The [retained-proof insert](../RE-002-i3929-elf-retained-proof/)
at 0x1454470 also reproduces its reserve edge to 0x14536c0.

The 88-byte map combines Nibbles and BranchNodeCompact, whose hashes
are held in an Arc. Its callback decrements the strong count at the
pointer loaded from +40. Only the final reference takes the indirect
tail jump. Two of the 234 21-byte text FDEs match outside the compiler
GOTPCREL field at offset 16. The distinct slots at 0x64df7f8 and
0x64dfb40 lead to the two 61-byte Arc drops. Both reproduce the
unplaced helper from this build and reach 0x635de30 through slot
0x64df4a0. The slot addresses never enter the compiler bodies.

Across three windows, 56 of 64 bytes match directly. All eight
different bytes are inside two open displacements. No credit is
added for the parents, helper bodies, allocator or vtable. The
observations support these instantiations but do not determine
unique dependency versions, type arguments or source locations.
Other comparator results for the parent windows remain intact.

## Controls and offline replay

The [direct driver](src/bin/direct.rs) takes the same two method
addresses in the executable crate. It retains the exact 22-byte
callback but emits a 20-byte branch callback with a direct PLT32
reference and a 1,795-byte reserve body. The separate library
build emits 21 and 1,848 bytes respectively. The [records](records.json)
retain these differences, the raw offsets and all compiler field
positions. The checker rejects individual literal bit flips, missing
fields, shifted starts and redirected parent and helper operands.

Use Rust 1.95.0, Python 3.12+, pyelftools 0.33, Capstone 5.0.7 and GNU
readelf. Populate the Cargo cache for [Cargo.lock](Cargo.lock) first.
The [log](offline.log) records two clean builds. The locked dependencies
retain their upstream terms. License copies for the emitted callbacks
and their contributing packages accompany this packet. Neither the
probe binaries nor captured executables run.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-guards
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for i in 1 2; do
    out=$(mktemp -d "$PWD/work/trie-guards.XXXXXXXX")
    CFLAGS=-g0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release \
        --offline --locked --manifest-path "$p/Cargo.toml" --target-dir "$out" -j2
    python3 -B "$p/compare.py" "$out"
done
```
