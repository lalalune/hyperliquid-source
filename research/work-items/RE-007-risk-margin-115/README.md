# RE-007 #3916 · Custom margin tables in perpetual metadata

Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Evidence and source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

The [risk inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
cites three perpetual metadata functions. The [margin resolver](../RE-007-node115-margin-resolver/)
belongs to the assets component under `l1/perp_meta.rs`. This packet
examines how the shared margin map is initialized, how later entries
are allocated and where asset registration consults it. No gate requested.

## Evidence

All ranges use ELF virtual addresses with exclusive ends. File offsets
for the measured .text windows are VA minus 0x1000. The verifier
authenticates the full target, reads the FDE lengths from .eh_frame
and decodes every instruction in each listed range. It also checks
each cited edge within the enclosing FDE and follows RELATIVE slots.

* DEX creation at 0x447edf0 calls the seed at 0x447f01b through
  slot 0x64e9658. Within [0x3c41b70,0x3c41fcf) the pointer at
  0x3c41bb6 selects 0x64fbf30, exactly 50 × 32 bytes into the
  LazyLock at 0x64fb8f0. Its state at 0x64fd8f0 follows 256 maps.
  The [initializer](../RE-007-risk-builtin-tier-aligned/) occupies
  the slot at 0x64fb8f0 via a relocation to 0x38dfb50.
  The [copy](../RE-007-node115-dex-registry-register-asset/) call
  at 0x3c41bd1 consumes an empty string view, the borrowed curve
  and the input word. The owned value goes into a BTreeMap at
  key 50. A fresh map cannot reach the replacement path.
* Converting that tree to an ordered compact map takes a stable
  key sort, duplicate removal at 0x3c41e70 and representation choice
  at 0x3c41e87. The [0x3d99870,0x3d99c31) helper compares the u32
  at offset 0 of adjacent 72-byte rows. On equality the loads and
  stores from 0x3d998c1 exchange the whole pair before destroying
  the older one. The retained key represents the later value. This
  arm is unreachable with just the seed row. The large-map branch
  starts above 64 entries, and compact storage shrinks to fit.
* The [registration study](../RE-007-node115-margin-table-registration/)
  describes seven transfers from the margin validator to custom
  insertion. Here the FDE starting at 0x38b4700 supplies one checked
  pair of calls, 0x38b4796 through slot 0x64e6b18 to 0x469be20 and
  0x38b47f4 through slot 0x64e6b20 to 0x3c42880. The insert and
  seed both call the same tree insertion at 0x3709ea0 and collection
  at 0x3dc5230. The insert, the inner asset registration at 0x3c42130
  and the resolver at 0x3c43150 call [the same key search](../RE-007-node115-margin-search/)
  at 0x4556c50 on compact storage. The resolver also references
  the seed's LazyLock and `l1/src/perp_meta.rs:247:72`.
* The [asset registration entry](../RE-007-node115-asset-registration-path/)
  calls the inner validator directly at 0x446bf88 and checks oracle
  alignment at `l1/src/clearinghouse/oracle/oracle.rs:110:13`.
  Its [price callback](../RE-004-perp-price-record-115/) refers to
  `l1/src/perp_meta.rs:163:38` and `:287:28`. The shared map lives
  at metadata +0x30. Owned tables are 64 bytes, with the tier map
  at +0x18 and an opaque metadata word at +0x38. The registration
  path accepts IDs below 50 without consulting this map.

## Implementation and comparison

The independently authored MIT source uses the repository's existing
locked allocator graph, a typed borrowed view, owning String and
two nested map types. The projected built-in rows model the observed
post-initialization state. The upstream sort specialization and the
retained independent uses of tree, deque and vector operations are
code-generation hypotheses. A result for a caller does not establish
source identity, its transitive callees, linker layout or execution.

| New FDE | Bytes | Equal raw | RELA fields | Equal outside fields |
| --- | ---: | ---: | ---: | ---: |
| 0x3c41b70, seed | 1,119 | 1,025 | 25 | 1,019 / 1,019 |
| 0x3d99870, alloc Vec::dedup_by | 961 | 929 | 8 | 929 / 929 |

The second row is a Rust alloc dependency specialized for the margin
row layout. [The comparison](compare_margin.py) masks exactly the
four bytes of each object PC32, PLT32 or GOTPCREL field. It checks
the address, kind and addend at each instruction against [the
records](records.json). Placing the references at the specified
#115 targets yields 2,080 / 2,080 bytes. This depends on the bindings.
The two builds also agree on the CIE, personality, CFA, LSDA,
call sites, types and filters in both measured FDEs. The 8,200-byte LazyLock data section
and Once vtable bytes, their data relocation offsets and the
Once Location including its source path are checked separately.

Nine of the twelve additional compiler symbols selected through the
seed's fields agree outside their relocations, including the dedup
row above. Three generated helpers differ in length. The view copy at
0x38b4cb0 is 357 vs 353 bytes, the tier tree iterator at 0x39077c0
is 958 vs 938, and the large representation builder at 0x388d2e0
is 470 vs 462. The raw comparisons are in [offline.log](offline.log).
The test builds also retain an earlier value-only swap. It gives the
same seed caller yet only 929 bytes for dedup, exposing the need to
compare callees. No other helper is submitted for coverage here.

The synthetic tests check all 256 projected slots, independent ownership
and metadata at 0, 1 and usize::MAX, repeated keys, both stable-sort
sizes and the 64/65 conversion boundary. For both submitted bodies
the verifier rejects a one-bit change at each position, including
operand changes through placement. It also rejects 33 retargeted
operands, 33 changed addends and four shifted starts.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. [run.sh](run.sh) uses two empty target
directories and separate locked, offline builds, then compiles with
eight codegen units, ThinLTO and import limit 150. Rust diagnostic
paths are remapped to the compiler source path seen at 0x646ea38.
Both builds must emit identical selected symbols, bytes and RELAs.
Replay canonicalizes generated symbol hashes across checkout roots,
preserving symbol paths and the alias pattern. The source tests use synthetic inputs.
The captured node is only read as ELF data.

```sh
p=research/work-items/RE-007-risk-margin-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/margin-replay.log
cmp "$p/offline.log" work/margin-replay.log
objdump -d -Mintel --start-address=0x3c41b70 --stop-address=0x3c41fcf artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d99870 --stop-address=0x3d99c31 artifacts/node/115/hl-node
```


## Results and limitations

This is static evidence for the seed and direct deduplication. The
opaque word, original type names, initializer body and transitive
dependency graph remain open. Attribution to perpetual metadata is
inferred from the shared map and its readers. The bounded edge checks
do not claim a complete caller census. Next compare the occupied and
vacant insertion paths and the validator rollback independently.
