# RE-005 #3912 — SendToEvmWithData and its two data writers

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis from checkout 0327af3ef6. The question is whether the owned
MessagePack arm and the two different ways to write its data field can be
reproduced together. This also addresses the open borrowed newtype call in
[the earlier separate build](../RE-005-action-writers-24064f0/README.md).
No progress gate change.

## Observations

Half-open ELF .text virtual addresses from complete FDEs follow. For these
addresses subtract 0x1000 for file offsets. Each source STT_FUNC has the
target extent. The first row alone receives first-party credit. Registration
assigns the owned data writer to foundation / vendored-crates.
The two borrowed rows independently check the existing
[wrapper registrations](../RE-005-i3912-data-wrapper/README.md).

| Role inferred from caller | VA range | FDE | Raw equal | Fixed equal | RELA fields |
|---|---|---|---:|---:|---:|
| Owned arm | 0x240f270–0x240f71e | 0xd0a188 | 1101/1198 | 1086/1086 | 28 |
| Owned data | 0x245b4b0–0x245b56e | 0xd11290 | 174/190 | 174/174 | 4 |
| Borrowed data | 0x24580c0–0x245812b | 0xd10bd8 | 93/107 | 91/91 | 4 |
| Borrowed newtype | 0x226b6b0–0x226b80c | 0x10e7220 | 316/348 | 312/312 | 9 |
| New windows | | | 1275/1388 | 1260/1260 | 32 |

The block starting at 0x2bcc3b9 advances the input by eight and passes
Action, SendToEvmWithData, type and sendToEvmWithData with lengths to
0x240f270 at 0x2bcc41e. This agrees with the [delayed projection](../RE-005-node115-delayed-action-wire/send-evm-data/).
The arm emits a twelve-entry header. After the tag and chain fields, it reads
four consecutive string descriptors. The fourth uses a separate key argument
at 0x5ed61a. The six field calls at 0x240f52b, 0x240f547, 0x240f563,
0x240f57b, 0x240f590 and 0x240f5b4 select recipient, address encoding,
destination chain ID, gas limit, data and nonce. The ID at +176 precedes
gas at +160 on wire. The two integer helpers both occupy 243 bytes but have
different instructions and keys. The data argument is a pointer to +96.

The owned field tests the flag at +27, writes fixstr4 and the immediate
`data` on the named path and jumps to 0x22781c0. The borrowed caller at
0x240f218 reaches 0x24580c0. That field references `data` at 0x45a158 and
0x25e8750 and jumps to 0x226b6b0. Both tail calls pass the 11-byte name
`Unvalidated` at 0x5f174d. This length bypasses the ten-byte extension
name check. The borrowed newtype reads pointer and length at +8 and +16.
Its text path calls 0x2a315b0 and 0x25e8750. Its binary path calls
0x25e8220. The extension error path references `expected tuple` at 0x5e90a1.

## Implementation and controls

The MIT [driver](driver.rs) uses an explicit tagged compound for the owned
arm and derives the borrowed serializer. U256 and the EVM record layout
follow src/node115-alt-trading-action-serialize. A Vec and an extra word
model the latter's four words. Their ownership and original type are open.
The synthetic Other type shares string and integer field methods. Reducing
its string fields from ten to six produces 1186 bytes and loses the separate
destinationRecipient argument. No comparison credit for that build.
The owned 348-byte newtype fails against the borrowed target at fixed byte
+57. The borrowed parent in this build is 1686 versus 890. Only its data
edge is used. The previous borrowed parent registration remains separate.

Two fresh builds give identical [bodies](bodies.bin) and [records](census.json).
All twelve comparisons qualify only after relocation. Besides the two borrowed rows, eight are cross-checks
of prior entries at 0x24586c0, 0x2458f40, 0x24585c0, 0x2459290, 0x2459630,
0x2674b80, 0x231e050 and 0x231dc90. They cover the other five field calls,
the four chain cases, reserve and growth. No duplicate registration.
Each field masked is four bytes with addend -4 from an actual PC32, PLT32
or GOTPCREL relocation. The replay checks offsets, linked symbols, target
destinations, literals, jump table and GOT pointees. It checks the
_Unwind_Resume import at PLT 0x63f0a50 via slot 0x64ee178. It rejects
both extent changes and a bit flip per byte, including displacement changes
through destination checks. Swapping the ID and gas calls passes masking
alone and fails both destination checks.

For the borrowed newtype, the 18 LSDA bytes agree. The CIE personality
pointer, FDE CIE distance, initial PC and LSDA displacement depend on
placement. The local FDE has four extra trailing DW_CFA_nop bytes.
Personality sizes agree at 1439. The other eleven comparisons have equal
CIE and CFI after excluding FDE CIE distance and initial PC, and no LSDA.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33
and binutils 2.42. From the repository root with locked dependencies cached
and fresh output directories run

```sh
p=research/work-items/RE-005-send-evm-240f270
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/send92a
bash "$p/build.sh" work/send92b
python3 -B "$p/census.py" --builds work/send92a work/send92b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
objdump -d -Mintel --start-address=0x240f270 --stop-address=0x240f71e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x226b6b0 --stop-address=0x226b80c artifacts/node/115/hl-node
```

Initial capture used --write with --builds. Registration uses
`python3 -B "$p/register.py"` followed by `make catalogue`. The build
uses the RE-010 deserializer harness lockfile (SHA-256
`f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655`).
Temporary serde and rmp-serde copies expose the tagged function pointer
and force inlining at two struct methods. The probe uses ThinLTO, 16 units,
overflow checks and LLVM cold-callsite-rel-freq=1. These choices reproduce
the measured bodies. Original build flags and crate partition remain unknown.

## Limits

[Offline results](offline.log) list seven unequal helper sizes, including
the owned newtype at 348 versus 457. Allocation internals, personality
identity, independent link placement, original data layout and execution
remain open. No vtable operand was observed in these bodies. Neither
captured nor rebuilt executables were run. Next isolate the inlining
difference in the owned newtype's human-readable and binary paths.
