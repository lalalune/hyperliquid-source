# RE-001 #3914 · Selected voter collection at 0x5348cf0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, rust-alloc dependency. Sources at c50d036fe3 plus the
independent MIT probe here. How does the tracker project a ballot
into a sorted set of 20-byte addresses?

## Evidence

The tracker at [0x5375fa0,0x5376539) calls [0x5348cf0,0x5348e8c)
twice, with displacement fields at +0x298 and +0x4d5. The two calls
follow [the paired key searches](../RE-001-agent-vote-57d5580/).
The [quorum helper](../RE-010-node115-part-l1-shared-04-proof/) at
[0x5373ab0,0x5373e34) reaches the same collector at +0x2c3. All
coordinates are ELF VAs. 0x5348cf0 copies 72 iterator bytes and calls
0x5b70020. Zero length skips construction. One element skips sorting.
The nonempty path allocates a 232-byte leaf and calls 0x4cacd70.
The insertion-sort call is direct. The large sort uses 0x64e0e68,
a relative pointer to 0x152d5e0. The latter calls 0x14f2f50.

## Interpretation and comparison

The Rust probe collects cloned keys from L1Map<Address, ()> into
BTreeSet<Address>. The tree iterator step stays out of line. The
borrowed ring iterator and the tree variant both supply size hints.
The other 32 bytes of the ballot are opaque. The two calls in the
probe's 814-byte clear_votes expose the same specialization. This
caller misses the 1,433-byte target and serves only as build context.
The build uses [the outer removal policy](../RE-001-round-2dccdf0/)
in a temporary copy. The unused third Win case models a possible
layout, with no claim about error semantics.

Instantiating the address set in the upstream type crate changes
the collector's direct sort call to a GOT reference. Keeping the
sort local gives a 421-byte negative control. The linked comparison
requires both builds to agree on the following seven FDEs.

| Target | Linked | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x5348cf0 | 0x5ab00 | 379/412 | 376/376 | 9 |
| 0x5b70020 | 0x51820 | 831/856 | 824/824 | 8 |
| 0x4cacd70 | 0x55720 | 2027/2121 | 2021/2021 | 25 |
| 0x53e5830 | 0x5ccf0 | 205/209 | 205/205 | 1 |
| 0x152d5e0 | 0x3cee0 | 294/326 | 294/294 | 8 |
| 0x5963a10 | 0x5cec0 | 134/142 | 130/130 | 3 |
| 0x5963650 | 0x5cdd0 | 221/233 | 217/217 | 4 |

Within the nine-body collection path, seven qualify outside relocation
fields and two differ in extent. Zero raw-equal in this link. Only
0x5348cf0 is newly registered, as rust-alloc like 0x451db50. This
adds no first-party bytes. No other collector or twin receives credit.

census.json stores the unmodified compiled bytes, hashes, .rela.text
fields and both frames. The checker resolves all 58 four-byte PC32,
PLT32 and GOTPCREL references against both images, including three
assertion strings and four source locations. It compares CIE and FDE
programs after address resolution. The linked sort FDE has four bytes
of trailing zero padding. The four exception table payloads match,
including 22 bytes of call sites in the collector. Controls reject
4,385 mutations across source bytes, target destinations and extent
boundaries. Every omitted field also loses qualification.

## Reproduce

From repository root on Linux x86-64 with cached locked dependencies,
rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and GNU
binutils 2.42 run

```sh
D=research/work-items/RE-001-round-5348cf0
(cd "$D" && sha256sum -c MANIFEST.sha256)
alloc=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
tmp=$(bash "$D/build.sh" "$alloc")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x5348cf0 --stop-address=0x5348e8c artifacts/node/115/hl-node
readelf -Wr "$tmp/first/upstream"
```

The allocator build provides two locked profiling jemalloc builds.
build.sh uses opt-level 3, checked overflow, three final codegen units,
ThinLTO and --emit-relocs. No captured or probe ELF runs. To regenerate,
add --write to the census command, then run
`python3 -B "$D/register.py"` and `make catalogue`.

## Limits

0x5138730 and 0x14f2f50 differ in this link, at 502 versus 534 and
1,747 versus 1,763 bytes. The replay separately verifies the existing
[map iterator](../RE-002-node115-wave20-mono-link/) and
[drift sort](../RE-002-node115-core-sort-link/) placements against
their exact target ranges. Their placements cannot substitute for
this link. Transitive allocator and panic bodies, whole data layout,
vtable coverage and component identity remain open. No gate change.
Next test a build keeping the tree search inline at 0x5375fa0 while
retaining both calls to the collector.
