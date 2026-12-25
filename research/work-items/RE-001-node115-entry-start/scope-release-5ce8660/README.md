# RE-001 #3929 · Which allocator owns each scope and thread release?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on f6d15e32c8453b0f93f509ba661d14196a33e33f.

## Reproduce from the root

```sh
d=research/work-items/RE-001-node115-entry-start/scope-release-5ce8660
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/scope.log && cmp work/scope.log "$d/offline.txt"
```

Python 3.12.3 with assertions enabled, pyelftools 0.33, Capstone 5.0.7,
readelf 2.42, rustc 1.95.0. Independent scope.rs uses std only.
Each cdylib object built twice with --edition=2021 -O --emit=obj.
Frame pointers off for scope and on for thread, matching observed prologues.
Only synthetic Rust --test code runs. Base make doctor and make verify passed.
Base make catalogue-check reported stale research/catalogue/byte-coverage.json.

## Evidence and comparison

The preceding thread-result-5ce8390 replay reproduced its offline log.
It stopped at the nested thread boundary. Both normal and exceptional
packet calls at ELF VAs 0x5ce83b8 and 0x5ce848a reference RELATIVE
0x64ecc50. At its destination the final strong decrement of *[scope+16]
passes the address of that slot through RELATIVE 0x64dfe58. This connects
two differently compiled bodies. The thread clears byte zero through the
nullable pointer at +24 even when its size at +32 is zero. Nonzero size
uses 0x64df4a0 with flags zero. The final thread weak decrement instead
tail jumps through free@GLIBC_2.2.5. The scope weak decrement releases
40 bytes via 0x64df4a0 both normally and on unwind from the nested call.
LSDA at 0x40346c routes offset 21 length 6 to offset 71. The unwind
edge describes the caller contract even though no throwing nested call
is established here.

| ELF VA, exclusive end | raw equal | placed equal |
|---|---:|---:|
| 0x5ce8660..0x5ce86cf | 99/111 | 111/111 |
| 0x5c98b40..0x5c98b89 | 67/73 | 73/73 |

Complete FDE ranges and catalogue body hashes checked. Six signed PC-relative
fields use object relocations with addend -4 and target call destinations.
No masks. LSDA 12/12. offline.txt retains raw bytes, slots and build hashes.
108 synthetic paths check release order, arguments, unchanged neighbors,
first-byte clearing and counts 1, 2 and MAX. 196 single-bit controls
cover every compared byte including LSDA. Invalid sentinel pointers are
never dereferenced in tests. Name ownership and Rust memory order are
inferences. No allocator internals, dynamic binding, complete unwind metadata,
whole ELF or startup reachability beyond the previous packet are claimed.
Both registrations already exist. No gate or registration requested.
Next trace how packet completion uses scope+24 before releasing scope+16.
