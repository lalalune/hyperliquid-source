# RE-006 #3915 · Which order slot receives the word at +0xe8?

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Existing FDE 0x58ec480..0x58ec4ed (exclusive end).
This replaces the [wave 1](../RE-006-node115-orderbook-fde-wave1/README.md)
candidate with a placed comparison using a real index map.

## Observed path

0x55556a0 and 0x55581e0 call this body at +0x1ae4, after a low-bit test
of r14b at +0x1ace. Both pass r13, the word at rsp+0x98 and r15.
The call at +0xa selects an index. A first return word other than 1
exits at +0x52. Otherwise rdx must be below the map length at +0x10.
Failure here goes to the bounds panic at +0x67. A 24-byte record from
the pointer at +8 supplies another index at record +0x10. If that index
is at least the length at +0x90, the routine returns normally. Otherwise
it reads a dword at the +0x88 pointer plus 272 times the index. Exactly
2 suppresses the write. All other observed control-flow paths reaching
+0x4b store the third argument at slot +0xe8. The code does not check a
user identifier here.

## Independent Rust and target-assisted placement

[slot.rs](slot.rs) uses safe Rust, the repository's MIT FastMap lookup,
and a Vec of slots. The opaque fields and names are projections.
The initial build without cross-crate ThinLTO called spot_index through
the GOT and produced 78 bytes. ThinLTO inlines that wrapper, yielding
109 bytes and a direct get_index_of call. The selected lookup's 319
unplaced bytes have the digest recorded by the earlier
[children comparison](../RE-006-i3915-children/README.md). That packet
also supplies its placed target digest. No helper is registered here.

The raw object matches 99/109 bytes including all 97 outside RELA fields.
The independent [book scan](../RE-006-i3915-user-slot-extend/README.md)
at 0x5b6d8f0 supplies three destinations. All fields are four-byte S+A-P
with addend -4, no masks. No displacement is taken from the setter.

| Local field | Kind | Scan field | Destination |
|---|---|---|---|
| +0xb | PLT32 | +0x9f | 0x4ef4010 get_index_of |
| +0x5d | PC32 | +0x1af | 0x649e918 indexmap/src/map.rs line 762 column 26 |
| +0x69 | GOTPCREL | +0x1bb | 0x64df620 resolving to 0x1680cbf |

The full code matches 109/109 after placement. The Location check uses
the local filename symbol's range within the merged string section and
the target RELATIVE pointer. The 24-byte CIE matches directly. The
48-byte object FDE includes four trailing zero bytes absent in the
44-byte target FDE. The verifier removes only those bytes, adjusts the
length and sets the CIE and PC fields at their observed VAs. All remaining
bytes agree. There is no LSDA. [records.json](records.json) retains
both raw unwind records, all relocation tuples, difference offsets,
target coordinates, helper digest and raw and placed hashes.

## Reproduce from the repository root

    p=research/work-items/RE-006-i3915-book-slot-write
    rustfmt +1.95.0 --edition 2024 --check "$p/slot.rs"
    python3 "$p/verify.py" >work/book-slot-write.log
    diff -u "$p/offline.log" work/book-slot-write.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

[verify.py](verify.py) builds just hl_i3908_b11_one with the existing
user-slot-extend manifest and lockfile, offline. It remaps the pinned
indexmap 2.10.0 source root to the observed prefix. See build() for exact
flags and [offline.log](offline.log) for tool versions. The verifier
performs two isolated release builds under work/, requiring identical
selected symbol bytes, relocations, unwind data, Location and lookup.
When replaying records.json across checkouts, only compiler-generated
Rust hash suffixes, LLVM numeric suffixes and anonymous constant hashes
are ignored, as Cargo hashes the absolute remap argument. The two fresh
builds compare names exactly, and records.json preserves the original
names. All byte comparisons are unchanged. Only Rust model tests run. They cover missing keys, empty and out-of-range
slabs, values at zero and u64::MAX, tags 0 through 3, adjacent fields and
aliasing of slots through different keys. No invalid IndexMap is
constructed. The comparison rejects a bit flip at every byte, each of
three shifted destinations and a shifted entry VA. Use `--write` to
regenerate records.json, raw.bin and placed.bin, then `--register` and
`make catalogue` for registry and generated files.

The meaning of the stored word, the callers' complete conditions and
helper, runtime and whole-ELF closure remain open. No new extent or gate
credit. Next trace r15 and the low bit of r14b back through both callers.
