# RE-002 #3929 · rustc-demangle split iterator on node #115

Linux x86-64 hl-node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet replay base `8d937f7e7fdb51b859b17a612e625be1f04f3457`.

## Result for integration

Upgrade existing foundation / rust-std window `node115-thinlto-5c4bdab`,
[0x5c4bdab, 0x5c4bf05), from 343/346 to 346/346 raw equal after
placement. Zero masks, zero new coverage bytes. The catalogue's four-byte
residual at +0x146 had differences at offsets 326–328. Replaying just the
three GOT fields reproduces those exact differences. The original sysroot
member differs at 12 bytes. See [offline.log](offline.log) for hashes,
field destinations and controls.

## Observations

RE-002-node115-vendor-inventory/inventory.json has no rustc-demangle
entry. RE-002-build-provenance/provenance-115.json records three std
dependency occurrences starting at file offset 0x43b242. The ELF contains
the 0.1.27 legacy.rs, lib.rs and v0.rs paths at 0x43b242, 0x4473f5 and
0x44b0ef. The installed Rust 1.95.0 std manifest selects rustc-dep-of-std
and library/Cargo.lock pins 0.1.27. The verifier checks that lock checksum,
compiler commit, release rlib and native member hashes. It replays the
distributed Rust object (MIT/Apache-2.0) without rebuilding the crate.

The object names core's SplitInternal<char>::next instantiated in
rustc_demangle. In the #115 ELF, three direct calls from the 895-byte
print_type closure identified in RE-002-node115-demangle-layout-link
reach this entry. The verifier reads the CIE encoding and FDE ranges
from .eh_frame and decodes all function bytes. All 17 jumps in the
iterator land on internal instruction boundaries.

## Placement inference

The final LEA references object record .152. Its length, line and column
occur 18 times in .data.rel.ro. In the object's ordered .data.rel.ro
sections the preceding record .149 has a unique metadata match in that
target section. Its relocated filename is rustc-demangle lib.rs at
339:30. Preserving adjacency predicts 0x64c1b58 + 24 = 0x64c1b70
before comparing the instruction. Both 24-byte records and their
R_X86_64_64 filename references agree with target data and RELATIVE
addends. The second identifies core str/pattern.rs at 461:55, the
utf8_encoded slice comparison in the installed source.

The other three fields use unique GOT relocations. The two local helper
addresses use the catalogue's memchr_aligned and slice_index_fail
assignments, checked here for FDE boundaries. The bcmp slot uses the
dynamic symbol (readelf -Wr shows GLIBC_2.2.5). Each disp32 uses the
object addend -4 and field VA. No instruction bytes come from the target.

This supports stock sysroot linkage for this instance. Helper semantics,
runtime bcmp resolution, global section ordering, exact node flags, LTO
history and possible private changes elsewhere remain open. No gate changes.

## Offline replay

Run from the root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
GNU ar 2.42 and Rust 1.95.0 x86_64-unknown-linux-gnu with rust-src.

```sh
p=research/work-items/RE-002-node115-dep-rust-std-rustc-demangle-proof
python3 -B "$p/verify.py" > work/demangle-replay.log
diff -u "$p/offline.log" work/demangle-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier flips one opcode and one linked displacement byte separately
and requires the comparator to detect each exact offset. No captured code runs.
