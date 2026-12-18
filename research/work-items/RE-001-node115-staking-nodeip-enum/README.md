# RE-001 #3929 · Staking NodeIp elements and the shared map reader

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 591b08e54d with the [peer sets](../RE-001-node115-staking-json-peer-sets/README.md).
All addresses are static ELF VAs with exclusive ends.

## Evidence

The [staking inventory](../RE-001-node115-staking-validator-set-json/inventory.tsv)
reaches the two enum readers through the disabled NodeIp sets. The walk
stops at registered sets, so this packet follows their element calls
explicitly. It also follows a second caller into the low enum reader.

| Caller | Call | Target FDE | Callers / sites | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x27ce8d0 | 0x27ce943 | 0x1de5140..0x1de5449 | 1 / 1 | 669/777 | 665/665 |
| 0x1e34300 | 0x1e34419 | 0x26fd470..0x26fd6bd | 6 / 7 | 517/589 | 517/517 |
| 0x3fc25f0 | 0x3fc2709 | 0x4230060..0x42302c3 | 4 / 5 | 541/611 | 539/539 |

[Comparison records](census.json) give the caller extents and instruction
bytes, outgoing fields, source and target hashes, differing offsets and
exception metadata. [Object bodies](bodies.bin) follow table order. Each
set has a PLT32 field at +282 for NodeIp::deserialize. The two object
variant seeds reference the two-byte tag Ip at 0x5f3ede and 0x7c821b
through 0x6437308 and 0x6483b68. The readers supply “IPv4 address”
at 0x5f1377 and 0x7d9d82. The error paths supply “newtype variant” and
tables 0x6420058 and 0x647b348. Both method slots resolve to 0x5c4f180.
Its 23 bytes reproduce exactly as Expected::fmt for &str. Count this
method once across both paths.

### Disambiguating the map

The [earlier map comparison](../RE-007-node115-dex-registry-identity-batch-10/census.json)
used a layout substitute for 0x27ce8d0. In the new build L1Map<NodeIp,
usize>::Rows::visit_seq matches 346/376 raw and 344/344 outside fields.
Its +116 operand names the matching 777-byte next_element_seed. Three
references from the latter to 0x64205b8 give a zero-sized Expected
table with alignment one. The +24 method 0x26a13d0 prints “a tuple
of size 2”. The first element call at 0x1de5259 reaches 0x26fd470.
The second at 0x1de52e7 reaches 0x1d77620.

An i64 probe gives the same pair instructions but a 385-byte number
reader against 389. Both u64 and usize give 342/389 raw and 341/341
outside fields for the number reader. The deciding evidence is in its
Expected tables at 0x6435570 and 0x6420000. Their method 0x26a1c00
writes five bytes from 0x94518f, “usize”. The compiled usize formatter
qualifies and the u64 formatter differs. The replay compares the local
table and method via fields +305 and +354. At +268 it checks the
target slot only. The recovered specialization supports an unsigned
machine index alongside a tagged IPv4 key. The enclosing FDE at 0x1f20570..0x1f2102d supplies
“enabled” and “ip_to_override_index” and its Expected slot at
0x6425f70+24 reaches 0x2a8e070, which prints “struct NodeGossipPriorityConfig”.
Both its calls to 0x2d94c50 lead to the same map. The object visitor
at 0x27bc430 independently calls the same key and index readers and
joins the sequence visitor at 0x2daa4d0. Its earlier i64 stand-in
therefore does not establish the index type.

The [RE-012 compiled struct](../RE-012-node115-priority-json-5260b00/README.md)
matches this enclosing reader at 2,515/2,749 raw and 2,505/2,505 outside
61 relocation fields. This is supporting evidence of a cross-component
use. Only selected bindings were checked. No node-runtime registration
or shared-source credit is requested.

The [gossip priority pair](../RE-012-node115-priority-json-5260b00/README.md)
at 0x525cf50 passes the same masked comparison. Its caller 0x599d880
and key and index destinations 0x5ab1510 and 0x525a510 differ. No
additional credit for this address or for previously compared callers,
formatters and helpers. Neither signed nor alternate unsigned probes
increase the count.

## Implementation and controls

[build.sh](build.sh) and [more.sh](more.sh) use the locked
[RE-008 harness](../RE-008-alt-state-type-decoders/harness/state),
including serde_json 1.0.154 and serde 1.0.229, with ThinLTO and import
limit 70. The two parent builds both give 592-byte NodeIp methods.
Direct roots with eight codegen units give the low specialization as
serde_json deserialize_enum for the derived visitor. With 16 units,
collection and record uses, and a reference to the JSON error drop
function, the high specialization is emitted as the derived Deserialize
method. Its cleanup passes a stack address to 0x42327b0 and the return
copies rbx to rax. These are probe settings. Original codegen units
and source boundaries remain unknown.

[trace.py](trace.py) compares independent builds. The only excluded
bytes are four per PC32, PLT32 or GOTPCREL relocation, 28 fields for
the pair and 18 per enum. Unmasked bit flips fail. A changed last
GOT byte in each enum and a changed numeric call in the pair pass the
mask but fail destination checks. Other controls shift call fields,
literals, exception data and function starts. Interpreted CFA programs
match. After resolving FDE initial PC and LSDA pointers and excluding
the CIE back-reference, all remaining FDE bytes match. The target
personality slot is 0x64efa28. The 64, 36 and 36 bytes at 0x1cded0,
0x23070c and 0x333404 match the complete respective object LSDA sections.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12, Capstone 5, pyelftools 0.33 and GNU binutils 2.42. Use fresh
output directories or reuse the parent builds. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-staking-nodeip-enum
prev=research/work-items/RE-001-node115-staking-validator-set-json
for suffix in '' b; do
    bash "$prev/build.sh" "low70$suffix" json
    bash "$prev/build.sh" "high70$suffix" json,io-drop-value
done
for suffix in a b; do
    bash "$p/build.sh" "direct10$suffix" 8 json
    bash "$p/more.sh" "enum11$suffix" enum
    bash "$p/more.sh" "usize11$suffix" usize
    bash "$p/more.sh" "row11$suffix" u64
done
python3 -B "$p/trace.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --cache to reuse the seven-component scan and --write to refresh
records. Repeating the three more.sh builds with suffix c permits
--third. Registration uses the census command with --register followed
by make catalogue.

## Results and limitations

Three distinct vendored-crates candidates allocated to staking, 1,727
of 1,977 bytes raw equal and 1,721 of 1,721 unmasked equal. The higher
reader has a derived method symbol but both bodies implement the shared
serde_json enum path. Conservatively exclude both and the map pair from
first-party staking counts. No gate or final denominator proposal.

Seven of ten direct or GOT helper FDEs qualify for each enum. The other
three in each band have different lengths.

| Helper | Low / high VA | Target bytes | Build bytes |
| --- | --- | ---: | ---: |
| peek_error | 0x1d75420 / 0x3ef1a90 | 102 | 207 |
| error | 0x1d77b20 / 0x3ef3450 | 71 | 207 |
| error drop | 0x26ae8e0 / 0x42327b0 | 103 | 258 |

The pair retains the peek_error gap and an external allocator call.
The caller's from_unique_rows target 0x2daa4d0 has 408 bytes against
405 in the build. The read.rs Location is 570:9 against 597:9 built.
The de.rs positions agree at 1750:17 for the pair and 1882:17 for the
enums. Source paths, recursive helper and data identity, personality
implementation, the external unwind resume binding at 0x64ee178,
link placement, non-FDE code and runtime behavior remain open.

Next check the other destinations of 0x1f20570 against the RE-012 build
and the three-byte extent gap at 0x2daa4d0.
