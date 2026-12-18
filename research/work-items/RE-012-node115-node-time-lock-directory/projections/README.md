# RE-012 #3927 · Which vector builders sit below the time-lock listing?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 46381636e50ceee19f5fe5f5b00cd6793df2e06d. Static ELF VAs only.

## Observations

The [listing comparison](../listing/README.md) stopped at two collector
extent mismatches. The [checkpoint study](../../RE-009-node115-checkpoint-listing/README.md)
placed the set builders separately and left both 832-byte callees open.
Here both vector specializations and their incoming edges agree in the
same two builds. The alerter call at 0x5a69f8e uses the first route.

| Slot | Wrapper | Call at +0xa8 | Call at collector +0x42 | Row byte 24 at +0x68 and +0x1d0 |
| --- | --- | --- | --- | --- |
| 0x64e09d0 | 0x15021d0 | 0x15b59e0 | 0x1540a40..0x1540d80 | cmp 1, jne keep |
| 0x64e0968 | 0x1501290 | 0x15b58c0 | 0x153f470..0x153f7b0 | test 1, jne keep |

The two 274-byte objects are identical before linking. Following their
actual PLT32 symbols to the next pair is necessary to distinguish them.
An extra Vec-only root also produces an identical non-directory body in
SpecFromIterNested. Its symbol is absent from the two collector edges.
Neither ambiguity earns extra credit.

The two paths share 0x15b5b00 and 0x153f900 before projection. Each
projection has five fields referencing 0x153b6d0. The empty-output
cleanup has a first call outside the loop at +0xa3 and a repeated call
at +0xc6. The cleanup after retention has just the call at +0x266.
The retained vector starts at four strings (96 bytes). Subsequent growth
uses 0x14cac50 and 0x14cab60. Rejected strings with nonzero capacity
are released through the pointer from 0x64df4a0. Unwind cleanup calls
0x1537df0 twice in distinct landing paths and 0x1539340 once.

## Implementation and controls

[roots.rs](roots.rs) uses the mapper evidence from
[directory admission](../../RE-012-node115-startup-directory-admission/README.md).
The byte flag models only 0 and 1 from is_dir. The concrete original
type and behavior on malformed rows remain unknown. The opposite tests
preserve the observed instruction distinction. Names and original
compiler options are inferred.

[build.sh](build.sh) uses the parent probe, vendored anyhow 1.0.86 and
Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
The 16 base units are optimized under release ThinLTO with overflow
checks. Limiting rotation during final optimization gives two 800-byte
objects. Running the standard loop-rotate pass on unmodified saved
post-ThinLTO bitcode using the bundled rust-lld gives both 832-byte
objects. The identical pass pipeline applies to every base unit.
The comparison uses the emitted relocatable objects. The Cargo executable
precedes that extra pass. Neither probe nor captured program is run.

[census.py](census.py) replays the caller, reads complete unique FDEs
and exact STT_FUNC sections, checks decoded CFI rules and LSDA bytes,
and requires each four-byte PLT32 or GOTPCREL field with addend -4
to correspond to a decoded operand. Placement uses observed destination
minus field VA minus four. The checker rejects each byte flipped at
bit zero, each destination shifted by one, short and long bodies,
swapped collector destinations and opposite filter bodies.
[census.json](census.json) holds target bytes, symbols, links, frames
and complete negative candidates. [bodies.bin](bodies.bin) contains
the unplaced objects' code with offsets in that record.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0 (59807616e), LLD 22.1.2 (1cb4e383), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/projections
for d in work/h74A work/h74B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/census.py" work/h74A work/h74B >work/replay74
    cmp "$q/offline.log" work/replay74
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_node_runtime_node_time_lock_directory_115
```

Registration uses `python3 -B "$q/register.py"` then `make catalogue`.
Only the two new rust-alloc dependency windows go into dep-rust-alloc-02.

## Results and limits

[Offline results](offline.log) cover 14 placed FDEs, zero raw matches,
4,395 raw-equal bytes, 4,376/4,376 equal outside 108 fields, 4,808/4,808
after placement. The two new windows account for 1,521 raw-equal bytes
and 1,520 equal outside 36 fields over 1,664 bytes. Six additional
callee mismatches in the final objects and both pre-rotation negatives
receive no aligned credit. No first-party count or gate change.
The comparison does not close external callees, the allocator,
mapper, iterator, sort and vector cleanup differences, all data or
linked unwind layout, or the alerter itself. Next check whether
0x153b6d0 agrees before late rotation and why 0x1539340 is four bytes short.
