# RE-001 #3914 · Inline vote-address collection at 0x22bc500

L1-shared, rust-alloc dependency. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 776eea9875 plus this MIT probe. Can the selected ballot
produce its owned address set with vector collection inside the caller
of the tree builder?

## Observations

All addresses are ELF VAs. The 1,433-byte [round tracker](../RE-001-round-2dccdf0/)
at 0x28abef0 calls [0x22bc500,0x22bc999) at 0x28ac187 and 0x28ac3c4.
The 561-byte body at 0x28a9b70 also calls it at 0x28a9d46. The checker
decodes the complete caller FDEs and requires the displacement offsets
+0x298, +0x4d5 and +0x1d7 respectively.

At 0x22bc514 the collector starts copying 72 bytes of iterator state.
Tag 2 at 0x22bc54c selects two consecutive pointer ranges, advancing
by 20. The tree path calls 0x2387b20 twice in the code, first to seed
the buffer and then in the loop. The copies at 0x22bc5bb read 16+4
bytes. Empty input zeroes root and length. Growth at 0x22bc835 uses
alignment 1 and size 20. A single item bypasses sorting, lengths 2–20
call 0x26c8910 with prefix length 1 and larger inputs dispatch through
0x64e0e68 to 0x152d5e0. The tree builder call is at 0x22bc8c9.
The [response collector](../RE-012-i3921-info-api-ownership-key-collector/)
at 0x22bdb00 has the same length and field positions. Two destinations
distinguish it, 0x1cf4750 at +0x3ca and slot 0x64e4e08 pointing to
0x36e2eb0 at +0x457. The replay checks both differences.

## Implementation and comparison

The [other tracker](../RE-001-round-5348cf0/) outlines vector collection.
Here the same Rust projection from L1Map<Address, ()> to BTreeSet<Address>
compiles with that step inline. Retaining both address and vote-action
sorts and a u64 vector reserve in five final codegen units reproduces
the call shapes. Dropping the vote-action sort gives a 1,171-byte
negative control. These are compilation conditions. The actual crate
partition remains unknown. The 814-byte clear_votes probe reproduces
two collector calls but misses the target caller. Its result enum,
opaque ballot prefix and second projection supply build context only.
The temporary map uses the [round removal policy](../RE-001-round-2dccdf0/)
and an out-of-line iterator step. No shared map was changed.

| Target | Probe | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x22bc500 | 0x562a0 | 1130/1177 | 1125/1125 | 13 |
| 0x1cdcdb0 | 0x44e00 | 2021/2121 | 2021/2021 | 25 |
| 0x26c8910 | 0x6ee00 | 234/238 | 234/234 | 1 |
| 0x152d5e0 | 0x3f540 | 294/326 | 294/294 | 8 |

census.json preserves compiled bytes, hashes, complete field tables
and frames. offline.log lists displacement offsets, types and both
destinations. Each field is four bytes, with PC32, PLT32 or GOTPCREL
checked against .rela.text and the decoded instructions. Checks include
dynamic slots, three assertion strings, four Locations, CIE and FDE
programs after resolving addresses and allowing trailing zero padding,
and the three LSDA call-site tables (35, 45 and 17 bytes). The checker
rejects 3,925 single-byte, destination and boundary mutations per link
and verifies each omitted field loses qualification.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils
2.42, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and the offline locked
profiling jemalloc dependencies run

```sh
D=research/work-items/RE-001-round-22bc500
(cd "$D" && sha256sum -c MANIFEST.sha256)
alloc=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
tmp=$(bash "$D/build.sh" "$alloc")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x22bc500 --stop-address=0x22bc999 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/probe"
```

build.sh uses opt-level 3, checked overflow, ThinLTO and --emit-relocs.
No captured or probe ELF runs. To regenerate, use --write on the census
command before registration with `python3 -B "$D/register.py"` and
`make catalogue`.

## Limits

Four of eight selected functions qualify outside fields. None is raw
equal. Only 0x22bc500 is new. No twin, first-party or gate credit.
For 0x2387b20 the probe calls a five-byte tail jump to a 502-byte
iterator versus 534 target bytes. The checker follows that relocation.
Vector reserve and finish_grow at 0x231e050 and 0x231dc90 give 117/142
and 177/233 bytes by length. Drift sort at 0x14f2f50 gives 1747/1763.
Separate existing placements of all four match the target and are
rechecked independently of this link. Transitive panic and allocator
bodies, whole data layout, vtables and component identity remain open.
Next isolate the reserve specialization across codegen units and
check whether the 142-byte version keeps the zero-size test.
