# RE-002 #11387 #3929 · JSON Content visitor call paths

Foundation, vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses with exclusive ends. Based on
[the tracked seed experiment](../RE-002-json-content-tracking/) at
62edfb6c9f. This tests the caller, recursive visitor and key conversion
candidates using real serde 1.0.229 Content.

## Results

| ELF FDE | Role in the probe | Build | Raw | Fixed | RELA | LSDA |
|---|---|---|---:|---:|---:|---:|
| 0x21e0cf0..0x21e10a7 | ContentVisitor::visit_map | value | 861/951 | 855/855 | 24 | 96 |
| 0x21e2490..0x21e266a | ContentVisitor::visit_seq | value | 425/474 | 422/422 | 13 | 56 |
| 0x26ec710..0x26ec826 | tracked next_key_seed | value | 246/278 | 246/246 | 8 | 36 |
| 0x2631b90..0x2631d43 | __deserialize_content_v1 | value | 383/435 | 383/383 | 13 | absent |
| 0x2631fc0..0x26328ba | tracked deserialize_any | reader | 2093/2298 | 2078/2078 | 55 | 140 |

Five unique complete STT_FUNC sections qualify at 4008/4436 raw and
3984/3984 fixed bytes. The 113 four-byte PC32, PLT32 and GOTPCREL
fields are the only masks. No linked-byte identity or gate claim.

## Edges and data

In the value build the sequence visitor's +126 calls 0x26ec830, then
0x1de45a0 and 0x26fc5c0. The map visitor's +329 calls 0x1dbdb50
which calls the same seed. At +163 the map visitor reaches 0x26ec710.
That branch calls 0x1db91e0 and uses field +178 for 0x2631b90.
The latter calls through 0x64e4ce0 to
[the UTF-8 reader](../RE-014-node115-json-utf8-text/) at 0x5c572b0.
Both RawVec growth helpers qualify, as do the paired Content
cleanups. Separate helper and twin credit is excluded.

In the reader build the seed's +143 calls 0x2631fc0. Its +422 and
+1264 reach 0x21e2490 and 0x21e0cf0. The 33 signed offsets at
0x5f2688 agree with the compiled dispatch table and stay within this
FDE. The source locations at 0x6437760, 0x6437990 and 0x64379a8 agree
with serde_json 1.0.152 read.rs at 570:9 and de.rs at 1434:17 and
1445:17 respectively. The key helper references the same read.rs
location. Build prefixes differ. No vtable substitution is used.

## Controls and gaps

[lib.rs](lib.rs) retains the tracked slice and a Vec reader in a
library with an independent binary consumer. The value build uses
16 root codegen units and also retains serde_json::Value from a slice.
Without that extra root the map and sequence still qualify but
next_key_seed is 213 bytes. With it, 19 of 21 measured functions
qualify, including the four selected above. Error cleanup at 0x26ae8e0
is 258 vs 103 and deserialize_any is 2155 vs 2298.

The reader build uses four root units and a Cursor reader of Vec<u64>
instead of Value. Twelve of 17 measured functions qualify, including
the seed, the 103-byte cleanup and deserialize_any. Its map and sequence
visitors measure 843 and 472. peek_error, parse_integer and error are
207/102, 619/390 and 207/71 compiled/target. Enabling both extra
roots at four units produces a 4048-byte deserialize_any. These builds
establish separate placements. Simultaneous closure, original source,
exact versions, runtime behavior, remaining relocation bindings,
complete unwind metadata and whole ELF identity stay open. Next isolate
the io::Error cleanup partition while retaining the value build's
two visitor bodies.

## Reproduce

Linux x86-64, Python 3.12.3 with pyelftools 0.33, rustc and cargo
1.95.0. Run from the repository root with locked dependencies cached
and fresh work/content-path-115/a and b. MIT probe, upstream terms
retained. [Build script](build.sh) uses the previous probe's manifest
template and Cargo.lock with one serde_path_to_error 0.1.17 unit,
ThinLTO, opt-level 3, overflow checks and the repository jemalloc ABI
model. No probe or captured code executes.

```sh
p=research/work-items/RE-002-tracked-content-visitors
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 "$p/visit.py"
python3 "$p/visit.py" --replay
python3 "$p/register.py"
```

[Offline log](offline.log), [raw sections](bodies.bin) and
[records](records.json) retain the two-build comparisons and failed
extents. Replay checks hashes, bindings, CFI after trailing zero
padding, LSDA bytes, each omitted relocation, first-bit corruption
and shifts by a byte in either direction.
