# RE-001 · #3906 · Which word selects the shared owner release?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends the [factory packet](../README.md) and the null qword tests
in #11443 at b5d4a81a61. It changes the teardown model and its tests.

With a non-null object pointer and an empty control block, the old
model reported a release. Its pair-wide emptiness check also read the
object pointer during teardown. [Before](before.txt) records 56 failed
combinations plus a guard against this extra read. The live reference
counts were already guarded inside SharedPtr.release. This corrects
which release calls the model issues and reports.

[Static disassembly and checks](static.txt) show two full FDEs. The
complete destructor at 0x5ff3000 and the deleting variant at 0x5ff3050
both load +0x38, test it and call 0x5d350c0 only if nonzero. They then
do the same for +0x28. Neither branch reads +0x30 or +0x20. The group
destructor follows. The deleting variant also issues a 0x40 sized delete.
Mutating either load to choose the object pointer or inverting either
conditional branch fails the site checks in each variant.

[aliases.cc](aliases.cc) constructs standard aliasing shared pointers.
Each [row](reference.txt) gives the presence mask, whether resetting the
cipher releases a reference and whether resetting the wrapped filesystem
does. Bits 0 and 1 describe the filesystem pointer and owner. Bits 2
and 3 describe the cipher pointer and owner. The fixture can hold a
live pointer with no owner or a null pointer with a live owner.
Both model paths agree with the C++ results for all 16 masks.
The tests repeat the masks with four encodings of zero, 128 paths in all.
[Offline output](offline.txt) includes the original packet verifier.

From the repository root, using Python 3.14, Capstone 5.0.7, GCC 16.2.1
and GNU binutils 2.42, with the pinned node available at its artifact path
and the existing work/hl-node-115.bin alias, run

```bash
set -eu
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-001-encrypted-fs-factory-115
w="$p/control-words"
d=work/encrypted-control-words
mkdir -p "$d"
g++ -std=c++17 -O2 -Wall -Wextra -pedantic "$w/aliases.cc" -o "$d/aliases"
"$d/aliases" > "$d/reference.txt"
cmp "$w/reference.txt" "$d/reference.txt"
python3 "$w/replay.py" > "$d/static.txt"
cmp "$w/static.txt" "$d/static.txt"
sed -n 's/^row //p' "$d/static.txt" | cmp - <(cat "$d/reference.txt" "$d/reference.txt")
python3 tests/test_encrypted_fs_factory_115.py
python3 "$p/verify.py"
```

Only the local probe and Python checks execute. Reference-count races,
allocator behavior, backing object identities and filesystem callbacks
are outside this check. No new binary comparison or gate is claimed.
