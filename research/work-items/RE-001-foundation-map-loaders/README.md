# RE-001 #3906 · Bulk loading two-map values

Foundation, rust-alloc dependency. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 73b9868a13. Can one compiled monomorphization account for
both in-lane siblings in the [width study](../RE-001-i11390-r6w05-btree-bulk-widths/)?

## Observed extents and references

Each ELF VA interval is an entire .text FDE with an exclusive end.
Each call column reports caller FDE start and direct E8 site.

| Target | First caller / site | Second caller / site | Raw equal | Final iterator cleanup |
|---|---|---|---:|---|
| 0x1cfc450..0x1cfd223 | 0x23a3660 / 0x23a3739 | 0x23a5cb0 / 0x23a5d9f | 3399/3539 | 0x1c5d3b0 |
| 0x1d3caf0..0x1d3d8c3 | 0x23a6eb0 / 0x23a6f89 | 0x23b91b0 / 0x23b929f | 3400/3539 | 0x1c5c640 |

At 0x1cfc5f2 the input advances 96 bytes. The 32-byte equality test
uses two packed compares. In the duplicate case 0x1cfc7bd multiplies
the first queue capacity by 104. At 0x1cfc87b the second size is
capacity times 32 times three. Each queue has an alternative path
that drains a tree through 0x24444f0 or 0x2448aa0. The separator
stores at 0x1cfc9b0 and 0x1cfc9d5 index keys and values at distinct
strides of 32 and 64. These observations explain the earlier width
probe's failure with plain integer arrays.

## Rebuild and limits

[main.rs](main.rs) uses the [map-pair model](../RE-001-foundation-map-pairs/)
in the borrowed L1Map entry implementation. Taking the insert address
instantiates the sorted loader. Walking both inner tree types exposes
two separate dying_next bodies. Keys, opaque payloads and field names
are representative. The binary does not establish their Rust identities.

One 3,539-byte post-ThinLTO NodeRef::bulk_push STT_FUNC in
[bodies.bin](bodies.bin) backs both windows at offset zero. The full
FDE scan also sees 0x4cccd80 and 0x4d12930 outside the lane. Neither
is registered here. Zero complete bodies match raw. Each target agrees
at all 3,395 bytes outside 36 four-byte compiler relocations (7 PC32,
8 PLT32, 21 GOTPCREL, addend -4). The CFI streams and 88 LSDA bytes
agree per target. [census.py](census.py) checks slot destinations,
dynamic import names, three assertion strings, four node.rs locations,
and the seven non-runtime direct helper calls in each body against
the corresponding compiled helper symbols. All seven compare equal
outside their own fields. The only differing loader destination is
at +0xdbf. Both 91-byte cleanup bodies call 0x2826ac0, then 0x1c560a0
at two sites. No caller or helper adds coverage.

Check every possible single-bit mutation per target, shifts by one,
length changes by one and a redirect at each operand. Substituting
the sibling cleanup still passes a masked comparison and fails the
destination check. Import limits 100 and 150 give 3,387 and 5,140
bytes, respectively. Neither passes the extent test. [offline.log](offline.log)
and [census.json](census.json) retain hashes, operands, differences,
controls and helper results. Full indirect xrefs, deeper helper graphs,
allocator and panic implementations, linked exception metadata and final
link remain open. The observed operands require no vtable mapping.
The next check is a joint build of both promotion and decode callers.
No identity gate change.

## Reproduce

Linux x86-64 on CPUs 0–4, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, Capstone 5.0.7 and pyelftools 0.33.
[build.sh](build.sh) uses sysroot only, opt-level 3, overflow checks,
four CGUs and ThinLTO import limit 120. All four probe object hashes
agree across clean builds. No linking or captured execution.

    p=research/work-items/RE-001-foundation-map-loaders
    d=$(mktemp -d work/map-loaders.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1cfc450 --stop-address=0x1cfd223 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x1d3caf0 --stop-address=0x1d3d8c3 artifacts/node/115/hl-node

Use --write with the census to generate the archive. For initial
registration run python3 -B "$p/register.py" followed by make catalogue.
