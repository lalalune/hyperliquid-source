# RE-005 #3912 · Owned MessagePack vote tuples at 0x5117420

Action-wire dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, reference 393a0a1a4f. Which method opens the four two-field
vote variants under the owned vector writer? Static analysis only.

## Evidence

The dispatch at 0x4d8879a in 0x4d86d80 passes Action, ValidatorL1Vote,
type and validatorL1Vote to 0x50d0cc0. The 5085-byte FDE passes a
one-byte name in r9 with lengths on the stack. [census.json](census.json)
contains the call blocks, addresses, raw differences and unwind records.

| Name | Call | Fields | Destination |
| --- | --- | ---: | --- |
| G | 0x50d0df6 | 2 | 0x5117420 |
| C | 0x50d0eca | 2 | 0x5117420 |
| P | 0x50d0f96 | 2 | 0x5117420 |
| Q | 0x50d106a | 2 | 0x5117420 |
| E | 0x50d115d | 5 | 0x51183e0 |

One complete FDE spans [0x5117420, 0x51176b4). Decimal offset +31
branches to +511 when the output vector is full. +51 writes 0x82
for the two-entry map. The first entry goes to 0x530dca0. Direct
and buffered name paths both call 0x57cf5d0. On buffered success
+229 checks the u32 count against its maximum and +236 branches
to +553 for overflow. Both panic descriptors identify rmp-serde
src/encode.rs line 525 column 17. The full paths differ.

+315..+345 shift the count by six, test the high six bits and compare
the product to 2^63 minus eight. +403 selects a nonallocating zero
capacity path with pointer 8. A nonzero size goes to the malloc slot
at 0x64df480. Allocation failure uses alignment eight. The success
path writes zero length at +477. This supports buffering 64-byte
serde Content values. The E call is a separate struct method with
80-byte elements and an existing registration. No additional credit
for E, a caller or a twin.

## Implementation and comparison

[build.sh](build.sh) adds a function pointer for the tagged tuple
method to the existing [CSigner harness](../RE-005-i3912-csigner-owned-variant/).
It uses that packet's temporary serde 1.0.229 inlining changes, rmp
0.8.14 and rmp-serde 1.3.0, with the existing RE-010 lockfile.
This retains the general argument list without reconstructing the
vote caller. The pointer retention and codegen settings are probe
choices. The original build graph remains unknown.

Two independent rustc 1.95.0 builds with ThinLTO, opt-level 3,
overflow checks and eight driver codegen units agree. The unplaced
object matches 608/660 bytes raw, the linked function 606/660.
Both match all 604 bytes outside the 14 compiler RELA operands.
Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4
are masked. Each destination, dynamic slot or panic record is
checked. CIE and FDE agree outside personality displacement, CIE
distance, starting PC and LSDA displacement. The 32 LSDA bytes
match raw. Two codegen units produce a 637-byte negative control.
Changing length by one fails. Flipping a bit at each position
either fails comparison or changes a checked destination.

## Reproduce

Run from the repository root on Linux x86-64 with GNU binutils,
pyelftools and the locked offline dependencies. Use fresh output
directories. Neither linked probe nor captured node is run.

```sh
p=research/work-items/RE-005-vote-rmp-tuple-5117420
for x in a b; do bash "$p/build.sh" "work/rt145$x"; done
python3 -B "$p/census.py" --builds work/rt145{a,b}/owned >work/tuple145.log
diff -u "$p/offline.log" work/tuple145.log
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" --register
python3 -B tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Remaining gaps

The entry, reserve, allocation error and overflow bodies agree outside
their own relocations. The local write_str spans 498 versus 650 bytes,
malloc 178 versus 194 and sdallocx 152 versus 165. Nested operands,
personality identity, helper unwind and placement remain open. No
vtable dispatch observed here. No first-party or gate change. Next
isolate the named writer at 0x51176c0, whose two name calls differ.
