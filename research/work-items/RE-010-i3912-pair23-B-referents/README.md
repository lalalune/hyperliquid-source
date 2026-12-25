# RE-010 #3912 withheld action codec copies

**Decision.** Keep all 119 original reuse proposals withheld. The historical
list covers 109 unique unwind ranges. Every range has a later registration,
but none is byte-identical to its registered source. For nine of the fourteen
now allocated to action-wire, the current comparison still reaches different
callee code. This static review requests no gate or additional byte credit.

## Reproduce

The target is Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Use a Git checkout containing both the issue snapshot
`e5abd0a601324a5734d58d7cc2b9580b6298b70d` and the comparison snapshot
`979e2fa219541d989738686f494d3d5c00d0d557`. The probe reads pinned
records and retained source slices via Git, verifies the local ELF digest
and decodes its .eh_frame, .text and .rela.dyn. No captured code runs.
From the repository root, with Python 3.12.14, Capstone 5.0.7 and Git
2.55.0 on Darwin 25.6.0 arm64, run

```sh
d=research/work-items/RE-010-i3912-pair23-B-referents
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$d/audit.py"
```

[offline.log](offline.log) records the check. The optional `--write` flag
regenerates [decisions.json](decisions.json) in this directory. One
generation and one independent process replay agreed byte for byte.
These are comparisons of retained Rust outputs. No new Rust build,
toolchain inference, node execution or signing is involved.

## Evidence

The four RE-010-i3912 packet suffixes below identify the original
`records.json` files. Their 158 `rule_h_withheld` entries include 39
starts already in the issue snapshot's generated comparison table.
Excluding these reproduces the issue's counts exactly.

| Packet | Proposals | Bytes | Callee size differs | Same size, different code |
| --- | ---: | ---: | ---: | ---: |
| direct-action-serializers | 77 | 43,013 | 69 | 8 |
| direct-action-decoders-wave2 | 24 | 9,243 | 18 | 6 |
| action-serializers-rmp0814 | 12 | 6,695 | 11 | 1 |
| action-traits-clone-debug | 6 | 1,748 | 5 | 1 |
| Total | 119 | 60,699 | 103 | 16 |

Ten starts occur in both serializer lists. Removing the repeated 5,384
bytes yields 109 starts and 55,315 bytes. All addresses are ELF VAs.
Sizes come from complete .text FDE ranges. They establish the comparison
bounds only. The original source is selected by the full symbol and size,
preferring a matching nonempty PLT32 callee-size signature where the
generator retained two candidates. The lowest accepted start using that
source is its reference. Both bodies must match that compiled source
outside its recorded four-byte fields.

Of 823 original symbol fields, 120 resolve to the same address. Another
two name equal bodies, 494 differ only in displacements, 182 have unequal
extents and 25 have equal extents with other code differences. An extent
mismatch takes precedence when a proposal has both failure types.
[decisions.json](decisions.json) gives the original source index and the
comparison for each proposal under `withheld`. The `registered` object
keys the replacement records by unique VA, with shard, ID, source and
target hashes, counts and current twin when available.

Each `changes` row gives the byte offset of the operand, verdict, left VA
and size, right VA and size, both instruction encodings, then the first
nonmasked difference as byte offset and two byte samples if applicable.
The left side is the original reference or the later chosen twin.
The right side is the candidate. Sites resolving to the same address
are elided. The conditional tail jump at 0x5ab19e0+3 uses a rel32
operand at +5. Restricting the scan to call opcodes would miss it.

## Implementation and comparison

The probe resolves rel32 and RIP-relative destinations from the instruction
end, following R_X86_64_RELATIVE slots. The historical one-level callee
test masks only four-byte RIP displacements and the immediate of five-byte
E8/E9 branches. Conditional branches in callee code stay unmasked. Source
body comparisons instead use only the four-byte relocation rows of that
source. The probe checks each field against a decoded operand. Results
apply to these windows and their named symbol sites only.

* At 0x261ac50 the +460 operand of `e840eef3ff` reaches 0x2559c60
  (1,723 bytes). The corresponding `e8e0d7f3ff` at reference 0x2616310
  reaches 0x2553cc0 (1,607 bytes). The bodies otherwise match the same
  compiled source outside recorded operands.
* At 0x3c6e7c0 and reference 0x2d57470 the +206 fields reach 0x4136810
  and 0x2262bd0 respectively. Both callees span 1,451 bytes. At +26
  the former has `83 3a 02` and the latter `48 83 3a 02`, a 32-bit
  versus 64-bit comparison. Callee length alone misses this difference.
* At 0x5431bd0 and current twin 0x5431b10 the +134 fields reach
  0x50ee060 and 0x50ede10. Both callees span 585 bytes and pass the
  one-level displacement test. Their +76 fields reach 0x51343f0 (471
  bytes) and 0x513d6b0 (534 bytes). This storage allocation is a
  counterexample to inferring recursive identity from the first level.

## Results and limitations

All original proposals combined agree on 56,693 of 60,699 bytes before
masking, including repeats. The following counts use each target once.

| Replacement at the comparison snapshot | Windows | Bytes | Interpretation |
| --- | ---: | ---: | --- |
| Different callee | 76 | 46,684 | Retain a body-only comparison |
| Different grandchild | 1 | 181 | Retain a body-only comparison |
| Alternate twin | 12 | 2,040 | The new twin passes the direct callee test |
| Separate source | 20 | 6,410 | Recheck that source independently for semantic identity |

Across 109 registered windows, 51,664 of 55,315 bytes agree with the
retained compiled candidates. The registered versions agree on 52,343
after the existing copy packet's placement of 173 operand fields. No
new placement is performed here. All 109 agree outside their 1,018
recorded fields. Zero are raw-equal. Those 109 include dependencies
and non-action allocations. Only 14 are now in action-wire, spanning
17,345 bytes. Three use separate sources and two have alternate twins.
The nine with direct callee differences span 15,208 bytes at 0x2f10d70,
0x44b2ac0, 0x44b3e20, 0x44c4cb0, 0x46c9b70, 0x50c7b10, 0x5382f60,
0x53aa8d0 and 0x5a2fe40.

Controls reject an opcode change, a truncated body, an overlapping mask
and an out-of-range mask. A changed displacement still passes the masked
byte test but changes the resolved destination. The probe also checks
same-address, unequal-length and same-length unequal-code examples.

A different helper body excludes strict reuse. It need not imply different
wire output. The audit does not establish all data referents, dynamic
dispatch, concrete generic types, transitive helper closure, exception
tables, action behavior or whole-ELF identity. Next trace why 0x50c7b10
at +111 reaches the 650-byte 0x57cf5d0 while 0x44ba320 calls the
532-byte 0x41c6610, then compare sources with those writer specializations.
