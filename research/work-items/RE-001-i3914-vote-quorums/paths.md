# RE-001 #3914 follow-up on the four signer-map copies

Do the four searches and four lookups actually clone the same maps? The original
search build alone leaves both deque calls unresolved. [paths.py](paths.py) checks
the distinct compiler objects against the Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[paths.tsv](paths.tsv) covers these eight functions and four prunes. The scope
comes from the [L1 inventory](../RE-001-node115-l1-shared-binary-inventory/operands.tsv).

| Clone | Search displacement | Lookup displacement | First pair | Second pair | Bytes |
| --- | ---: | ---: | --- | --- | ---: |
| First map, tree | 2674 | 706 | 0x245deb0 | 0x52396c0 | 1299 |
| First map, deque | 2689 | 604 | 0x24ea0d0 | 0x583a870 | 881 |
| Second map, tree | 2874 | 816 | 0x2467470 | 0x521b8a0 | 1302 |
| Second map, deque | 2886 | 835 | 0x24f49f0 | 0x5856030 | 923 |

The [lookup probe](../RE-010-node115-l1-shared-quorum-and-get-twins/probe)
with three codegen units matches the fixed code and unwind records of all eight
clone destinations. Each search reaches the same four addresses as the lookups
in its pair. Both tree definitions also match in the search build. Its deque
definitions are 880 and 929 bytes. Those discrepancies stay in
[paths-calls.tsv](paths-calls.tsv). Shared addresses cannot distinguish the two
key types within a pair.

The two conversion operands at 0x451210 and 0x450170 recur in all searches
and prunes. The prunes also load 1.0 at 0x4592b0. The 28 panic Location
references match through the relocated pointer to the full file name as well
as the length, line and column. Together these account for 48 previously
unrecorded fields across 12 complete functions, 26,840 fixed bytes out of
28,168, and 176 unwind call sites. Only compiler displacement fields of four
bytes each are excluded from the fixed comparison.

The two callers at 0x5afa3b0 and 0x5afa5d0 reach 0x5373e40 and 0x5374b70
respectively. Their prunes are in reverse address order, 0x5376f80 then
0x5376540, also reached from 0x5afadd0 and 0x5afa7f0. The
[prune crate](../RE-009-node115-agy-abci-b1/crate) with four codegen units
matches all four parents. At displacement 2314 the linked IntoIter destructor
has four more trailing zero CFA bytes than each target. Seven units reproduce
the destructor separately, including its unwind record. No parent match is
claimed from that build.

Of 284 call or import fields, 164 have matching helper code outside relocations
and matching unwind records, four have the separate destructor match, 60 differ
in extent, 12 resolve to memcmp and 44 name external addresses only. The
external labels come from Rust. Nested helper operands, whole-image placement,
ownership and component identity remain open.

Offline reproduction with rustc 1.95.0, ThinLTO and two fresh output directories
gave identical [compiler records](paths.json.xz) and [results](paths.log).
The node was only parsed.

```sh
d=research/work-items/RE-001-i3914-vote-quorums
out=$(mktemp -d "$PWD/work/quorum-paths.XXXXXXXX")
bash "$d/paths_build.sh" "$out"
python3 -B "$d/paths.py" "$out"
python3 -B -m unittest tests.test_l1_shared_quorum_paths_115 "$d/test_packet.py"
```
