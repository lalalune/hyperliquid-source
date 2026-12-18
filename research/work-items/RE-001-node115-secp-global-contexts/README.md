# RE-001 #3929 · Which contexts precede the signal registry?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against c50f97b5a3204031f7cb91cc633e09974b70ca08 plus the
lane's earlier packets. The two empty-attribution S3 residuals at indices
121325 and 121328 were previously observed as external qword users in
[signal registration](../RE-002-node115-signal-registration-link/README.md).
This packet compares both closures separately. Allocation is foundation,
dependency vendored-crates, following the [native-tls Once precedent](../RE-002-node115-p19-native-tls-once/README.md).

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33 and capstone 5.0.7, with cached Cargo.lock
dependencies or after `cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"`
with p as below. Only the compiler, build dependencies and static readers run.
The final linker is replaced with true. Neither probe nor capture runs.

```sh
p=research/work-items/RE-001-node115-secp-global-contexts
for d in work/i5ctx-a work/i5ctx-b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial production used --record for the first build and --register for the
second followed by make catalogue. The probe takes references to the global
contexts of the two public Rust crates with global-context enabled. The release
profile uses ThinLTO, checked overflow and tikv-jemallocator 0.6.0. Cargo
pins both dependency graphs. The replay saves post-ThinLTO objects and selects
by Once symbol and the referenced FFI symbol before looking at body bytes.

## Observations

All addresses are ELF VAs, ends exclusive. Both FDEs agree with the entire
312-byte compiler symbols. Each vtable has size and alignment 8, a shim at
+24 and a closure at +32. The separate 18-byte shims call their respective
closures. Both were already registered and receive no additional credit.

| FDE | Once vtable | shim | global | LSDA | context.rs lines |
| --- | --- | --- | --- | --- | --- |
| 0x5c4e0c0..0x5c4e1f8 | 0x64c1d28 | 0x5c4e200 | 0x64fff48 | 0x3fdbf0 | 201, 168 |
| 0x5c4e240..0x5c4e378 | 0x64c1de8 | 0x5c4e380 | 0x64fff50 | 0x3fdc04 | 211, 178 |

The tag is cleared before the comparison with 1. Both pass 0x301 for size
and creation, select mallocx below 16 bytes and malloc otherwise, and handle
a non-null previous context via clone_size, destroy and sdallocx. Five
operands in each body refer to one .bss word. Neither touches 0x64fff58.
The size calls use GOT slots 0x64ec4b8 and 0x64ec4a8, resolved by RELATIVE
records to 0x63399c0 and 0x632b2f0. The compiler references v0_11 and
v0_10_0 respectively. Each pair of context.rs Locations has column 73.
The second path explicitly names secp256k1-0.30.0. The first is unversioned.
Both also cite std/src/sync/once.rs at 159,50. The replay checks line and
column against both objects, the paths by suffix to allow vendor roots,
the unwrap text, LayoutError dispatch and the PLT resume symbol.

## Comparison and limits

The 0.31.1 and 0.30.0 context constructors inlined into std::sync::Once
closures explain these results. Exact upstream revisions remain inferred.
Both clean builds agree. Two of two are relocation-qualified, zero raw-equal.
Of 624 bytes, 476 agree raw and 432/432 outside 48 compiler-provided four-byte
PC32, GOTPCREL or PLT32 fields agree. Each destination is checked before
acceptance. Both 20-byte exception tables match. The unlinked bodies happen
to hash alike but come from different objects with distinct symbols and
relocations. Swapping the version mappings fails both ways. Each body also
rejects a changed opcode, truncated extent, changed exception table and a
bit flip in each of the 24 displacements.

[records.json](records.json) records symbols, body hashes, difference offsets,
all fields and resolved destinations. [closures.bin](closures.bin) contains
the two unmodified compiler sections in table order. [offline.log](offline.log)
preserves the comparison and controls. This does not establish the exact
sys crate patch version, whole helper bodies, CFI equality, dynamic behavior
or final link layout. No gate change. Next check the inlined Once users of
each table against the matching crate's GlobalContext::deref.
