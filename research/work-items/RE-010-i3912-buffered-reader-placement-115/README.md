# RE-010 #3912 · Two buffered readers at their node addresses

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input revision 871c83a302ed. Static analysis only.

| Complete .text FDE | Compiled bytes equal before placement | Fixed bytes equal | Four-byte fields | Equal after placement |
| --- | ---: | ---: | ---: | ---: |
| [MultiSigPayload](../RE-010-node115-multisig-payload-20f00b0/README.md) at 0x20f00b0 | 4,210 | 4,166 | 101 | 4,570 |
| [OidOrCloid](../RE-008-i3912-oid-or-cloid-rmp-421af50-115/README.md) at 0x421af50 | 450 | 446 | 13 | 498 |

The [offline comparison](offline.log) retains each unlinked object as the
prior candidate. It decodes every outgoing instruction operand again and
checks the recorded destination, ELF relocation form, and zero initial
field. A GOT reference uses the slot address. The resolved callee address
would give a wrong displacement. The two sdallocx calls of OidOrCloid use
slot 0x64df4a0. For the multisig reader, six interior literal references
use addends other than −4. Accounting for these offsets gives 44 consistent
symbol bases in the first reader and 10 in the second.

All 114 displacements use **destinations read from #115**. No independent
link or full identity is claimed. The comparisons do not resolve the
multisig data.rel.ro contents, the mismatching Action drop, or the allocator
stand-ins. See the linked packets for the Rust sources and raw object controls.

```sh
p=research/work-items/RE-010-i3912-buffered-reader-placement-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/place.py"
python3 -B -m unittest tests.test_i3912_buffered_reader_placement_115
```
