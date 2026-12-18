# RE-005 #3912 · Pretty JSON for setSubDeployers at 0x4623ab0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 19ef4f833e. Static comparison of one vendored serde_json
sequence writer. Which record layout and field order does the
OutcomeDeployOperation writer use for this array?

## Observations

All addresses are ELF VAs. In the 8,087-byte FDE at 0x44bb100 the
instruction at +1892 references setSubDeployers at 0x7d189c. The next
instruction supplies length 15 to 0x46708b0. At 0x44bb8c3 the serializer
calls the measured .text FDE [0x4623ab0, 0x4624220).
[The census](census.json) retains this block and the body hashes.

Decimal offsets hereafter refer to the array writer. At +31 and +35
it loads the base and count from bytes 8 and 16 of the second argument.
The indentation increment guards against usize::MAX. After writing
`[` at +71, a zero count branches to +1456 to restore the saved level
and close with `]` at +1473 after a capacity check. For nonempty input,
+91 through +104 form the end pointer as base + count + 21 × count.
Each successful iteration advances by 22 at +164.

| JSON key | Call to 0x4713ba0 | Record access |
| --- | ---: | --- |
| variant | +491 | +537 takes the address of byte 1 for the call at +564 |
| user | +600 | +646 takes the address of byte 2. At +706 the encoder receives lengths 42 and 20 |
| allowed | +747 | +725 reads byte 0. At +812 its low bit selects the true or false stores |

The variant helper 0x3c0b800 indexes signed 32-bit displacements from
0x7b3748. The compiled helper and node resolve the same five names and
lengths in tag order despite different block offsets.

| Tag | Node block offset | Built block offset | Name |
| ---: | ---: | ---: | --- |
| 0 | 20 | 23 | registerAndAssociateNamedOutcomeFromTemplate |
| 1 | 206 | 194 | registerQuestionFromTemplate |
| 2 | 116 | 110 | registerStandaloneOutcomeFromTemplate |
| 3 | 161 | 152 | settleOutcome |
| 4 | 68 | 68 | settleQuestion |

## Implementation and comparison

[driver.rs](driver.rs) adapts the [cancel sequence probe](../RE-005-i3912-pretty-cancel-sequence/README.md)
to a repr(C) record with a flag byte, the project's SubDeployerVariant
and a 20-byte address. The wire order differs from the storage order.
The model covers valid inputs only. The original field types, validation
of invalid tags and decoding remain unknown. [build.sh](build.sh) uses
the RE-010 rmp0814 lock, serde 1.0.229 and temporary serde_json 1.0.154
profiles for the borrowed writer, nested fields and known-empty array.
The build uses rustc 1.95.0, checked overflow, ThinLTO, two codegen
units and inline hint threshold 225. These are reproduction settings.

Two clean builds reproduce [the object section](bodies.bin) and the census.
One of one FDEs qualifies outside relocations. Zero are raw equal and
zero remain unmatched. 1,753/1,904 bytes match raw. All 1,748 bytes
outside the 39 four-byte PC32, PLT32 and GOTPCREL operands with addend
−4 match in both object and linked text. CIE, range and CFI match
after excluding CIE distance and initial PC. Neither FDE has LSDA.
Swapping variant and allowed keeps the record stride but produces
1,948 bytes. Replay rejects truncation and flips one bit per byte,
checking that each masked mutation redirects the operand.

The three copies use the memcpy GLOB_DAT slot at 0x64df508. No vtable
call was observed. Three panic helpers agree outside their relocations.
Reserve, key, variant and address helpers have compiled/node sizes
127/142, 1046/520, 465/480 and 300/260. Diagnostic paths and line
numbers differ. No credit for callees, the caller or twins. Helper
identity, external resolution, placement and whole-ELF identity remain
open. No gate change. Next isolate the variant helper's writer load
before dispatch in the build versus inside each arm in the node.

## Reproduce

From the repository root on Linux x86-64 with cached dependencies and
fresh output directories. [offline.log](offline.log) records tool versions,
source digests and results. Neither captured nor rebuilt ELF is executed.

```sh
d=research/work-items/RE-005-i3912-pretty-sub-deployers
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/l72/suba
bash "$d/build.sh" work/l72/subb
python3 -B "$d/census.py" --builds work/l72/suba work/l72/subb
python3 -B "$d/census.py"
```

The two-build command accepts `--write` to regenerate the records.
Register on an unregistered base with `python3 -B "$d/register.py"`
and regenerate with `make catalogue`.
