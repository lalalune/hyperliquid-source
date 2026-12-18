# RE-005 #3912 · Hip3 map collectors at 0x50548f0 and 0x5013810

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire callers. Both Serializer::collect_seq instances are Serde
dependencies under foundation / vendored-crates. Reference tree 947b0d8ede.
Question: why does one map collector have twelve extra bytes and the
other twelve too few?

## Evidence

The [cap writer](../RE-005-caps-map-5121bf0/) and
[fee writer](../RE-005-i3912-pretty-vote-variants/) matched while their
collectors differed. All coordinates below are ELF VAs with exclusive
ends. The replay checks both compiled Hip3DeployAction candidates
against the complete caller at 0x519c740, including switch entries
and variant literals. Only one candidate calls matching instances of
both writers. Following those writers' PLT32 symbols gives the following
full .text FDEs. Each has matching linked symbol size, CIE and CFI,
without LSDA.

| Variant site and key | Writer and call | Collector | Control | Raw | Outside fields |
|---|---|---|---:|---:|---:|
| 0x519cf88 setOpenInterestCaps | 0x5121bf0 at 0x5121dc0 | 0x50548f0..0x5055042 | 1886 | 1791/1874 | 1766/1766 |
| 0x519d20e setDeployerFees | 0x512da40 at 0x512dc0d | 0x5013810..0x5013e41 | 1573 | 1522/1585 | 1501/1501 |

The first collector tests for a value at 0x5054af3 and 0x5054d5b.
Absent values write null at 0x5054b51 and 0x5054da4. The two
present-value calls at 0x5054b01 and 0x5054d67 reach the u64 writer
at 0x50fc010. The empty path at 0x5054be7 computes the pointer at
offset 24 before testing rax. The second collector sends the payload
to 0x519a2b0 at 0x5013a1f and 0x5013b86. Both references to that
helper verify the scale and growthMode keys. Tree steps reach
0x5139c70 and 0x51382d0 respectively, three times each. Both use
escape at 0x50a3510 and reserve at 0x5963a10.

## Model and controls

The [Rust patch](project.patch) changes only the ring branch of the
scratch L1Map iterator. A named iterator implements next by taking a
borrowed pair, then returning separate key and value references. It
forwards size_hint. The control maps a closure over the same rows.
Both retain the tree branch, optional cap and fee types. This change
suffices for both exact extents under the measured build. It does
not uniquely identify the original iterator source.

Two separate builds reproduce [object text](bodies.bin), [comparison
records](census.json) and [log](offline.log). Zero raw matches, two
relocation-qualified, no reused bodies. All 48 fields are call
displacements, width four with addend -4. Capstone decodes the full
extents and checks call offsets against object fields. All 46 direct
calls have matching destination bodies outside their own fields.
The two indirect calls use the memcpy import at 0x64df508. There
are no additional object relocations or identified vtable references
in these bodies. The verifier checks measured destinations and rejects
every single-byte XOR-1 mutation, each omitted field and +/-1 lengths.
Nested relocation and helper unwind closure, other instances and
linked placement remain open. No caller, helper, twin or gate credit.

In the same build the u and setFundingMultipliers edges from
[the tagged variant comparison](../RE-005-tagged-json-5118ff0/)
lead to distinct compiled collector symbols. Both now give the
2,080-byte object hash already registered for 0x5012860 by
[the pair-store packet](../RE-002-i3929-pair-store-json-seq/).
The previous 2,109-byte mismatch remains in the original log.
This check adds no window. Next compare the remaining pretty
collector instances for the margin and funding keys.

## Reproduce

From the root on Linux x86-64 using fresh directories, Python 3.12,
pyelftools, Capstone, binutils 2.42, rustc/Cargo 1.95.0. The script
uses the locked RE-010 serializer harness with overflow checks, ThinLTO,
16 dependency units and three final units. No target or linked probe
execution.

```sh
d=research/work-items/RE-005-map-collectors-50548f0
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x50548f0 --stop-address=0x5055042 artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x5013810 --stop-address=0x5013e41 artifacts/node/115/hl-node
bash research/work-items/RE-005-caps-map-5121bf0/build.sh work/caps26
bash "$d/build.sh" work/ip26
python3 -B "$d/census.py" work/ip26/first work/ip26/second work/caps26/first >work/ip26/replay
diff -u "$d/offline.log" work/ip26/replay
```

Append `--write` to regenerate and `--register` to register through
register_census_delta in dep-vendored-crates-06, then run `make catalogue`.
