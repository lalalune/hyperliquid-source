# RE-002 #11389 · Which vector unwinds the 88-byte sort buffer?

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 440ee96ffbb1aede7507657cac83669ffecafd4c. ELF VAs, static only.

## Evidence

Replace node115-i3929-hse-2eee4a0 with rust-alloc Vec drop glue,
[0x2eee4a0,0x2eee4fc), FDE 0x11bd238. Keep the old http candidate
in the same-extent census as a negative. Its 104-byte stride and
register differences leave 69/92 raw and 69/76 fixed. The new
[probe](rows.rs) gives 76/92 raw and 76/76 fixed across two builds.
Use the object hex and four RELA entries in [offline.log](offline.log).
No new coverage length or gate request.

Caller 0x2eeeee0 allocates capacity times 88 at +62, stores capacity,
pointer and zero length at rsp, rsp+8 and rsp+16, and passes rsp to
this guard at 0x2eeefeb. On success it calls slice cleanup with length
zero at 0x2eeef9b. The guard instead loads length and pointer from the
vector and calls the same slice FDE 0x2ee8820 (+20 PLT32 field).
Both exits skip release at zero capacity. Otherwise +48 and +80
GOTPCREL reach slot 0x64df4a0 (RELATIVE 0x635de30), with flags zero,
and the unwind path continues through +88 PLT32 to 0x63f0a50.

The row follows the representative in node115-rsc-2ee8820. Its actual
type and comparator remain unknown. This build emits 1251 bytes for
the slice versus 934 in the separate qualified record. No recursive
identity, LSDA identity, allocator implementation or original build
claim. Increasing the trailing array by two words changes just +35
and +72. Individual bit flips fail at all 92 offsets including masks.

## Reproduce

From root after make fde-index, Python 3.12, Capstone 5.0.7,
rustc 1.95.0, LLVM 22.1.2, GNU readelf. Temporary objects only.
The allocator models the project's sized jemalloc calls. No linking.

```sh
p=research/work-items/RE-002-node115-i11389-a/sort-scratch-88
python3 "$p/check.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
readelf -Wr artifacts/node/115/hl-node | grep 00000000064df4a0
```

Base make doctor completed. Base make verify failed on the packet
digest for src/node115-agent-erase-state/nonce.rs and make catalogue-check
reported overlapping target windows. Neither shared input was edited.
Next test the full 286-byte caller as driftsort_main.
