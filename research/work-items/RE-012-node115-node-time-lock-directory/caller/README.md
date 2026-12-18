# RE-012 #3927 · Which alerter failures reach 0x5a6a5a2 and 0x5a6a5b7?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 19ef4f833e053278c2f3e81ebfb6d29bbaa5d232. Static ELF VAs.
The [directory result](../drop/README.md) leaves the caller open.
The [startup comparison](../../RE-012-node115-startup-end-height-rebuild/joint/README.md)
found the parse helper under another caller. The
[connector](../../RE-012-node115-client-deadlines/connector-children/README.md)
calls the literal helper. Here both families and the two shared cleanup
helpers are compiled together and bound to the alerter.

## Reproduce

From repository root, fresh output directories, locked offline packages,
Linux x86-64 rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh) adds a retained
From<ParseIntError> function pointer to the directory probe. Same vendored
anyhow 1.0.86, release ThinLTO, overflow checks, 12 base CGUs, save-temps
and Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
Only static analysis of compiled objects. No binary execution.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/caller
for d in work/k73A work/k73B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/caller.py" work/k73A work/k73B >work/caller-check73
    cmp "$q/offline.log" work/caller-check73
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

[caller.py](caller.py) reads the unique 0x5a69e60..0x5a6a635 FDE and
decodes its 116-byte LSDA at 0x3e8fec. [records.json](records.json)
records the caller bytes, 18 rows, eight selected call sites, both
tables, object and native code, operand bindings and unwind data.
[offline.log](offline.log) contains the digest and per-body counts.

* Empty collection at 0x5a69fe6 branches to 0x5a6a4c9. RDI points at
  the 24 bytes `no local time lock files` at 0x93ae98. 0x5a6a4d5 calls
  0x4ece1f0, which calls 0x4ece530. R15 preserves the returned pointer
  across optional vector release. RBX remains zero. At 0x5a6a0cd R12
  receives that pointer and the next instruction saves it at RSP+8.
* On parse failure 0x5a6a2fc zero-extends AL into EDI and 0x5a6a2ff
  calls 0x4ece7b0, which calls 0x4ece3f0. R12 and then R13 preserve
  the returned pointer across optional buffer releases. 0x5a6a332
  saves R13 at RSP+8.
* Each report uses slot 0x64e0b18 pointing to 0x150b310. The return
  PC is precisely the end of the protected interval, so select by
  return PC minus one. Each normal and exceptional drop reloads RSP+8,
  reads the first pointer and calls its first slot. The two normal
  drops both have cleanup 0x5a6a5f3. Exceptions during either landing
  pad drop instead select action 1 and reach 0x1680cab via 0x64df4c0.

| Origin | Table | Report | Normal drop | Pad drop | Slot zero | Object bytes |
| --- | --- | --- | --- | --- | --- | --- |
| Empty | 0x649e448 | 0x5a6a16d | 0x5a6a17b | 0x5a6a5a2 | 0x4ecde40 | 72 |
| Parse | 0x649e508 | 0x5a6a3d2 | 0x5a6a3e0 | 0x5a6a5b7 | 0x4ecde90 | 64 |

Both destructors span 72 code bytes. Swapping them fails placement
because the normal and exceptional release sizes differ. The +32
drop_front slot also gives matching code in the exploratory comparison.
Slot identity follows the constructor relocation and first-slot call.
Both destructors reference 0x582ae20, whose four direct frame releases
reference 0x5b1f490.

## Results and limitations

The two builds agree on eight complete STT_FUNC and FDE pairs, zero raw
matches, 931 raw-equal bytes and 1,064 placed bytes. All 912 bytes outside
38 PC32, GOTPCREL or PLT32 fields agree. Each field uses destination
minus field VA minus four. Destinations are observed in #115. Decoded
CFI and source exception bytes agree. [Controls](caller.py) reject
single-bit corruption at every code position, every destination shifted
by one, shorter and longer extents, dispatch redirects and four LSDA
mutations. The caller is excluded from those compiled totals.

Assumes intact values and returning helpers. Enumeration failure at
0x5a69fe0 and read failure at 0x5a6a20e bypass the respective conversions.
These bindings cannot be generalized to every visit to the reports.
No credit for other table methods, external GOT callees, panic path
pointer identity, the caller itself or previously compared twins.
No registry or gate change. Next trace the two bypass producers.
