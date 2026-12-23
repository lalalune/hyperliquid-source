# RE-002 #11363 Full month selection and mixed string pools

Foundation dependency, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision eb00801f818bb8a03120a3abc9b2982179a8a940. Static analysis only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, rustc 1.95.0 (59807616e), rust-lld 22.1.2, GNU readelf 2.42. Both independent builds agree on the object and all extracted sections.
Proof of change: The earlier short-month comparison left this second selection open. Propose 23 disjoint data windows in records.json, offset into decoded linked.hex. No overlap with 33,149 catalogue windows on the base. The totals are 266 .rodata, 1,152 .data.rel.ro and 1,728 .rela.dyn bytes, all raw equal without masks.
Runtime logs: records.json contains ELF VA traces, FDE triples, placement inputs, object relocations, window hashes and the negative link. linked.hex preserves the independently linked bytes.

## Reproduce

From repository root with the sibling chrono-ordinal and chrono-month-slices packets replayed as documented there. The latter provides the ELF section reader.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-long-months
python3 "$p/replay.py" > work/long.json
cmp work/long.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

At 0x150ed33 the unsigned guard rejects indices above 732. The LEA at 0x150ed3e addresses the ordinal bytes. The sum shifted by six must be nonzero and the unshifted sum at most 831. After decrement and scaling by 16 the LEA at 0x150ed68 selects 0x63fc518. The loads into R14 and RBX consume both pointer and length. All six sites have the same pattern. The descriptor base is 264 bytes above the short table in every case.

The no_std Rust input in replay.py groups January, March, April, August, September and October into 39 bytes at short names +66. May aliases short names +12 and receives no new credit. Five shared addresses are observed anchors from the first group's RELATIVE addends. Those addresses apply unchanged to the other five copies. The grouping is an inferred placement model. Rustc --crate-type=lib --emit=obj -O emits 12 absolute relocations. With the recorded section starts, rust-lld -flavor gnu -shared -Bsymbolic produces all 72 complete 24-byte entries. The target first slot locates each run for comparison. ELF section headers translate VAs to file offsets.

## Results and limitations

First and last byte flips fail in all 23 windows. Substituting the second local pool in the first link preserves every name and descriptor byte but changes RELATIVE records 0, 2, 3, 7, 8 and 9. No independent prediction of global placement, original merging process, full CFG, helpers, vtables or gate. Next check whether both weekday arrays can be linked from the same pool anchors.
