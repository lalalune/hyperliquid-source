# RE-005 #3912 · The two OutcomeSettlement MessagePack writers

Component action-wire. Linux x86-64 node #115. All addresses are ELF VAs.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 98d620e7ae. Static comparison only. Can a single Rust row type
account for the two [inventory leads](../RE-010-node115-action-wire-owned-inventory/candidates.tsv)
also seen under the outcome sets?

## Evidence

The direct variant is `settleOutcome`. In 0x2901c80..0x2902a59, the two
eight-byte fragments at 0x2901f3d and 0x2901f4c overlap by three bytes
in the output. The call at 0x2901f69 goes to 0x28ff740..0x28ffaa6.
In 0x2902a60..0x29032c2, the load at 0x2902cb2 points at the same
13 bytes at 0x5ff30a. The call at 0x2902cdd goes to 0x28ffab0..0x28ffcc6.
The checker selects the two OutcomeDeployOperation instances called
from OutcomeDeployAction and requires their object call relocations at
+746 and +638 to name the selected row writers. Both complete callers
match outside relocations (3195/3545 and 1833/2146 raw). No caller or
second instantiation of the same machine code is credited here.

The [first set](../risk-outcome-record-set-115/) at 0x226c320 calls
0x28ff740 at 0x226c49b and 0x226c4cb. The [other set](../RE-015-node115-direct-outcome-set/)
at 0x2271480 uses 0x28ffab0 at 0x22715fb and 0x28ff740 at 0x227162b.
These cross-references explain the shared use. The direct variant,
five keys, matched code and symbol chain support allocation to the
action payload. No exclusive ownership of all users is inferred.

Both write outcome, settleFraction, details, nameAndDescription and
sideNames in that order in map mode. The longer copy embeds the first
three keys as pairs of overlapping immediates. The shorter one uses
five references into .rodata. Both pass the seven-byte newtype name
`SideMap` at 0x5ea8db for the last value, at payload offset 96.
The pair starting at offset 48 uses its own out-of-line function.

## Implementation and comparison

[build.sh](build.sh) copies the MIT serializer from
`src/node115-alt-trading-action-serialize` into an isolated Linux build.
It uses the locked RE-010 rmp 0.8.14 harness, Rust 1.95.0 and ThinLTO.
The name and description use a two-field tuple struct with an outlined
Serialize implementation. The two sides use a fixed array within
SideMap. The control changes only the array back to a tuple. It loses
the SideMap reference and shortens each writer by 16 bytes. This tests
a compatible representation and inlining choice. It cannot recover the
original type spelling or prove a compiler annotation.

| Start | FDE bytes | Tuple control | Raw equal | Equal outside relocations | Matched calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x28ff740 | 870 | 854 | 803 | 802/802 | 7/14 |
| 0x28ffab0 | 534 | 518 | 462 | 462/462 | 2/12 |

[comparison.json](comparison.json) records offsets, masks, raw differences,
callees, control hashes and unwind bytes. [bodies.bin](bodies.bin) holds
both full objects' text ranges. Only 26 PLT32 calls and nine PC32 data
operands are masked, each four bytes with addend -4. All nine strings
are checked at their resolved addresses. All four .eh_frame extents,
CIEs and CFI agree and none uses an LSDA. No row jump table or vtable
is involved. Controls reject a changed literal, a shorter extent and
mutations at both boundaries and a call opcode.

## Reproduce
The build extracts the serializer at the reference above with git archive.
The later OrderWire change in df04e8870d affects code generation across
the crate. The locked dependencies and harness sources are unchanged.

Run from the repository root. [offline.log](offline.log) records the
two clean builds, comparisons and tool versions. No compiled executable
or captured program runs.

```sh
p=research/work-items/RE-005-i3912-settle-outcome
for n in a b; do
  bash "$p/build.sh" "work/fresh13$n"
  python3 "$p/check.py" --objects "work/fresh13$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The seven reserve calls to 0x231e050 and the two header calls to
0x25e7670 and 0x25e7940 have matching helper code outside relocations.
The integer, string, name pair and SideMap helpers still differ in size.
In particular the pair helpers are 160 vs 163 and 153 vs 156 bytes
(object vs node). Next determine whether retaining the return pointer
explains those three bytes in each. Helper dependencies, linked addresses,
complete data identity and whole-ELF equivalence remain open. No gate change.
