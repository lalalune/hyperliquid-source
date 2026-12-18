# RE-001 #3929 · CStaking broadcaster and disabled IP sets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. Base 3ab27147e4 plus
the [validator set packet](../RE-001-node115-staking-validator-set-json/README.md).
Which other set readers on the staking paths are library code?

## Evidence

| Set | Sequence call | Map call | Reader extent | Raw | Equal outside relocations |
| --- | --- | --- | --- | ---: | ---: |
| User | 0x1e9238b | 0x1d7a5bd | 0x1e32230..0x1e326e7 | 1107/1207 | 1099/1099 |
| NodeIp | 0x1d703b5 | 0x1d7a962 | 0x1e34300..0x1e346e2 | 896/994 | 890/890 |
| User | 0x4004ea7 | 0x3ef5702 | 0x3fbfd40..0x3fc021f | 1137/1247 | 1135/1135 |
| NodeIp | 0x3eefa25 | 0x3ef5a7d | 0x3fc25f0..0x3fc2a01 | 935/1041 | 933/933 |

The [inventory](../RE-001-node115-staking-validator-set-json/inventory.tsv)
identifies two referrers per FDE. CStaking readers 0x1e91e20 and 0x4004910
call the User readers. Their map visitors at 0x1d793e0 and 0x3ef45b0
each call both readers. The two other NodeIp callers are 131-byte
SeqAccess next_element functions at 0x1d70370 and 0x3eef9e0. Both
match at 125 raw bytes and outside the two call fields, and both were
already registered. Call site +0x45 in both probes matches the NodeIp
edge. The enclosing CStaking and map bodies have different extents.
Their source call edges support type inference only.

The [locked harness](../RE-008-alt-state-type-decoders/harness/state/l/src/lib.rs)
models broadcasters as BTreeSet<User> and disabled_node_ips as
BTreeSet<NodeIp>. Both User readers pass 20 to memcmp through 0x64dfb50.
The four Expected tables lead to “a sequence” and serde_json Locations
give read.rs 570:9 and de.rs 1750:17. These are consistent with the
inferred types and with library ownership. The generic diagnostic alone
does not distinguish the types.

## Implementation and comparison

[compare.py](compare.py) checks two builds per feature set using the
same import limit 70 probe as the prior packet. [Records](census.json)
give target and source hashes, complete differences, masks, field targets,
raw call bytes, compiler symbol edges and relative CFA programs. The
[body pool](bodies.bin) holds four different post-ThinLTO STT_FUNC bodies.
Only four-byte PC32, PLT32 and GOTPCREL fields are masked. Checks include
a shifted field, shifted string, interior address, wrong set size and
unmasked bit changes. All four interpreted CIE and CFA programs match.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils
2.42, pyelftools 0.33 and Python 3.12. Reuse the previous packet's
object directories or start with fresh ones. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-staking-json-peer-sets
prev=research/work-items/RE-001-node115-staking-validator-set-json
for suffix in '' b; do
    bash "$prev/build.sh" "low70$suffix" json
    bash "$prev/build.sh" "high70$suffix" json,io-drop-value
done
python3 -B "$p/compare.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write on compare.py for regeneration and --register on census.py
followed by make catalogue for registration.

## Results and limitations

The four dependency windows total 4,489 bytes, 4,075 raw-equal and
4,057 equal outside fields. They resolve four of the 85 reachable open
staking entries in the frozen inventory. No first-party member changes.
The 756 proposed staking FDEs still include 29 unregistered members.
Other call destinations, data placement, encoded exception metadata,
the full Cargo graph and behavior remain unresolved. No gate request.
Next investigate why the two map visitor lengths differ from 25,938
bytes in both builds.
