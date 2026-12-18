# RE-001 #3929 · CStaking dispatch and the jailed_signers reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs and exclusive ends. Source base 9a7dff5d02. The count uses a
frozen catalogue and explicit overlays described below. Component staking.

## Dispatch evidence

Which of the outside nodes in the [previous walk](../RE-001-node115-evm-broadcaster/inventory.tsv)
are CStaking visitors? [trace.py](trace.py) checks one caller per visitor,
the field classifier, the target dispatch table and the independently built
reader. [records.json](records.json) includes raw calls and guards, offsets,
body hashes, table and diagnostic evidence and field-reader comparisons.

| Call PC | Visitor FDE | Classifier | Field table | Target / object bytes |
| --- | --- | --- | --- | ---: |
| 0x1e91f0b | 0x1d793e0..0x1d7f619 | 0x2ba7990 | 0x5cf260 | 25145 / 25938 |
| 0x40049fb | 0x3ef45b0..0x3efa21a | 0x3bd5b00 | 0x7bec68 | 23658 / 25938 |
| 0x49e383d | 0x48045b0..0x48099a2 | 0x5474570 | 0x7f1b74 | 21490 / 21676 |

All 26 guards in each build and each target lead to duplicate-field
diagnostics in the same key order. The 17 missing fields have the same
names. Swapping gms and vms or shortening a table fails. The JSON paths
follow the non-whitespace branch and the colon check to the value call.
The MessagePack check reuses the [RE-008 comparator](../RE-008-staking-cstaking-map/verify.py)
including its marker partitions and the two exclusions at indices 2 and
13. The unknown-field arm participates in helper comparison. Each row
below counts distinct destinations within one visitor.

| Visitor | Equal outside object fields | Raw equality on those helpers |
| --- | ---: | ---: |
| 0x1d793e0 | 8/22 | 10424/11306 |
| 0x3ef45b0 | 7/22 | 6489/7068 |
| 0x48045b0 | 16/20 | 54691/58181 |

Only four-byte compiler relocation fields are masked. Flipping the
first byte fails. The MessagePack comparison checks field offsets and
bytes only. These helper results support the field assignments and give
no new registration credit. The two JSON PendingWithdrawals calls at
index 18 reach 0x1ea05e0 and 0x404eaa0. Both Expected vtables resolve
through +24 to functions supplying 25 bytes at 0x79d0c6. The former
reader remains unmatched, including a 5353-byte p05 candidate versus
5146. The latter already has a separate comparison.

These observations support staking ownership of the three type-specific
visitors. All three complete bodies are unequal in extent, with no
truncation, common mask or aligned credit. The [prior owner analysis](../RE-001-i11362-w09-staking-map-owner/README.md)
also identifies 0x1d793e0. StrRead is the successful probe type for the
nested readers. The original JSON reader spelling remains uncertain.

## Two compiled dependency windows

At 0x1d7abee the jailed_signers arm calls the first body below.
Its object and sequence paths call the second at displacement fields
+0x4e4 and +0x712. Fields +0x47a and +0x9b6 reach 0x1e2bb70.
The second body's fields +0x2b5 and +0x506 reach the
[Round map](../RE-001-node115-round-sets-27e8f70/README.md) at 0x2d672f0.

| Expected string | FDE | Raw equal | Outside fields | Expected table / method |
| --- | --- | ---: | ---: | --- |
| struct EpochTracker | 0x1f0c9c0..0x1f0e46a | 6329/6826 | 6290/6290 | 0x6425d10 / 0x2773e50 |
| struct EpochValues | 0x1f4a3a0..0x1f4b06a | 2981/3274 | 2962/2962 | 0x6426550 / 0x2773390 |

[epoch.py](epoch.py) checks both builds, including identical STT_FUNC
bytes, relocation offsets, kinds, addends and interpreted unwind programs.
[census.json](census.json) retains both sets of symbol evidence, exact
difference offsets and all field destinations. Each details.fields row
gives offset, ELF relocation type, addend, symbol, resolved address and
any relative relocation there. [bodies.bin](bodies.bin) holds the two
pre-link bodies. Masks cover PC32, PLT32 and GOTPCREL fields only.
An interior start and flips at both unmasked ends fail. A one-bit call
redirect survives masking and fails the independent destination check.

The p05 build names BTreeSet of User. Its CSigner alternatives give
6435 and 2981 bytes. The enclosing RE-008 model uses CSigner. Neither
specific key identity follows from these comparisons. We allocate the
two serde_json deserialize_struct specializations to vendored-crates,
consistent with 0x3fdb350. Only the generated CStaking visit_map bodies
above are added to the first-party proposal here.

## Seven provisional inventories

[recount.py](recount.py) joins the preceding inventory to catalogue
c4e583b495 and the verified staking-nodeip-enum, evm-broadcaster and
current epoch windows. It repeats both direct and relocated-data walks
from every proposed member. [counts.json](counts.json) reports the
boundary sizes, indirect sites, changes and hashes. [members.tsv](members.tsv)
gives half-open extents, evidence keys, locations, name references and
sample referrers. Prior keys refer to the preceding inventory by VA.
Each physical range appears once. Exact body copies share a raw_group.
A second compilation or candidate does not add another member.

| Component | Proposed | Raw | Relocation only | Extent miss | Open |
| --- | ---: | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 192 | 0 | 12 |
| evm | 578 | 170 | 335 | 0 | 73 |
| staking | 759 | 345 | 383 | 5 | 26 |
| dex-registry | 616 | 180 | 426 | 0 | 10 |
| l1-shared | 607 | 49 | 509 | 0 | 49 |
| info-api | 537 | 99 | 430 | 0 | 8 |
| evm-rpc | 165 | 10 | 136 | 0 | 19 |

The five misses include 0x182ac30 and 0x2fb0a00 already compared by
RE-008. Three are local comparisons described here. The two new aligned
dependency windows leave the old first-party proposal. The resulting
3610 members remain provisional. No gate request. Computed calls,
unresolved data boundaries, non-FDE code, exact helper identity, LSDA,
link layout and behavior remain open. Next compare the cleanup paths
in the two PendingWithdrawals readers and resolve the set key binding.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3,
binutils 2.42, pyelftools 0.33 and Capstone 5.0.7. Use fresh output
directories, existing offline locks, release optimization, overflow
checks, ThinLTO and saved pre-link objects. No captured execution.

~~~sh
p=research/work-items/RE-001-node115-staking-map-closure
q=research/work-items/RE-001-node115-staking-validator-set-json
h=research/work-items/RE-001-node115-vendored-p05-json-access
for s in '' b; do
    bash "$q/build.sh" "low70$s" json
    bash "$q/build.sh" "high70$s" json,io-drop-value
done
sed 's/-j4/-j2/' research/work-items/RE-008-staking-cstaking-map/build.sh >work/rmp13.sh
for s in a b; do bash work/rmp13.sh "rmps13$s"; done
CARGO_BUILD_JOBS=2 bash "$h/build.sh" work/p05a13
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --manifest-path "$h/harness/Cargo.toml" --target-dir work/p05b13
python3 -B "$p/trace.py"
python3 -B "$p/epoch.py"
python3 -B "$p/recount.py" --cache
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write on each packet script to regenerate records in that order.
The cache comes from the complete scan in trace.py. Registration uses
the last Python command with --register followed by make catalogue.
