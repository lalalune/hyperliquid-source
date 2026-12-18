# RE-005 #3912 · Hip3Deploy tagged pretty JSON newtypes

Action-wire on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison. Does the funding writer traverse a flat vector of pairs
or prepare the two representations of the project's L1Map? Which sites use
the same monomorphization? Two complete .text FDEs, both vendored serde
dependencies. No caller, nested helper or repeated site counted separately.

## Node observations

The FDE starting at 0x36aef70 assembles Action, Hip3Deploy, type and
perpDeploy at the call to 0x36a8550 at 0x36b1486. Each block below passes
Hip3DeployAction, advances the payload pointer eight bytes, sets the variant
index in ecx, and supplies a named slice in r8 and r9. Two branches reuse
the push and call at 0x36a90b6. These are observed edges, not an exhaustive
caller inventory. All addresses are ELF VAs and ends are exclusive.

| Block | Index | Key | Call site | Writer FDE |
| --- | ---: | --- | --- | --- |
| 0x36a908a | 8 | setFundingMultipliers | 0x36a90b7 | 0x471daf0–0x471df1f |
| 0x36a89e2 | 9 | setFundingInterestRates | 0x36a90b7 | same |
| 0x36a905c | 10 | setFundingClamps | 0x36a90b7 | same |
| 0x36a87ab | 14 | disableDex | 0x36a87d8 | 0x471ec30–0x471f02c |

The outer dispatcher also passes Action, VoteGlobal, type and
VoteGlobalAction at 0x36b0549 to 0x46bd4e0. Its 0x46be66e call passes the
one-byte name u to 0x471daf0. This reuse is independent of the three
Hip3Deploy arms. The wire names come from referenced bytes and lengths.

Decimal offsets below start at the respective FDE. Both load the delegate
from +0x40 at +14, check indentation for increment overflow at +23,
call 0x4713ba0 at +118 and +273 and escape a string at +224 via 0x46708b0.
For disableDex, +341 and +345 load the payload pointer and length from
+8 and +16. The writer emits an opening quote at +370 and calls the same
escape helper at +384.

For funding, +349 negates the first word and +352 jumps on no overflow.
Only the signed minimum reaches the fallthrough. That path distinguishes
a null pointer from a populated representation. The other path uses a
length at +24, handles zero separately, and computes a split at the buffer
boundary. Three multiply-by-three and shift-left-four pairs at +449, +460
and +471 give 48-byte elements. Both paths prepare an iterator for the
call to 0x463a930 at +545.

## Inference and limits

[driver.rs](driver.rs) instantiates the project's UnvalidatedString and
UnvalidatedMap with PerpCoin and DecimalString. The latter's L1Map tree
and ring iterators explain both branches and the pair stride. A sequence
of pairs on the wire alone would not distinguish these storage models.
This test bounds the writer layout. Exact key and value types, validation,
the full caller layout and parser behavior remain open. No crate changes.

The driver retains two serializer method pointers and a pretty Action
root. The two-arm caller is checked by name, key, index and destination.
[build.sh](build.sh) uses the existing RE-010 rmp0814 harness lock.
In temporary copies it exposes serde 1.0.229 TaggedSerializer and
specializes serde_json 1.0.154 with the
[borrowed writer profile](../RE-005-i3912-pretty-force-epoch/profile.py).
[profile.py](profile.py) restores direct delimiter writes, adjusts two
inline hints and reborrows the inner writer for begin_object. The build
uses checked overflow, ThinLTO, two codegen units and an inline hint
threshold of 225. These are experimental settings.

## Comparison and controls

The two clean builds agree on [bodies.bin](bodies.bin) and
[census.json](census.json). The first contains whole unlinked sections.
The second records references in the linked builds and node, object
RELA entries, caller blocks, helper comparisons and unwind bytes.

| Writer | Raw equal | Four-byte RELA operands | Equal outside RELA |
| --- | ---: | ---: | ---: |
| 0x471daf0 | 991/1071 | 20 | 991/991 |
| 0x471ec30 | 932/1020 | 22 | 932/932 |

Linked bodies also agree off those operands. The mask covers only actual
object PC32, PLT32 and GOTPCREL displacements with addend −4. CIEs,
FDE lengths, ranges and CFI programs agree, excluding CIE distances and
initial PCs. Neither has LSDA. Flipping one bit per byte breaks comparison
outside those operands and changes resolved destinations inside them.
Truncated extents fail. Borrowing the outer writer at begin_object keeps
both lengths but moves the r15 load at +39 past two state updates. All
18 bytes from +39 through +56 differ.

The vector control uses the UnvalidatedVec of pairs shape from
src/node115-alt-trading-action-serialize/src/deploy.rs. At +333 it loads
a pointer and count then calls out directly. Its funding body has 879
bytes. Its disableDex sibling also changes to 869 bytes, so length alone
is a weak discriminator. The target's two-way iterator construction and
the positive comparison provide the stronger evidence.

The key, escape and three panic helpers agree outside their respective
relocations and have equal CFI. The sequence helper at 0x463a930 has
2,080 bytes versus 2,788 compiled. Its exception records remain open.
Reserve at 0x43bd910 has 142 versus 127 and different CFI. The indirect
calls through r13 at +680 and rbp at +552 use memcpy GLOB_DAT at
0x64df508. No vtable dispatch observed in these bodies. Panic text
agrees. Location records point to ser.rs with different paths and lines.
Nested edges, final placement, external resolution and whole-ELF identity
remain open. No gate change.

## Reproduction

Run from the repository root with fresh output directories, cached
locked dependencies and the Linux x86-64 tools in [offline.log](offline.log).
Neither executable is run.

```sh
d=research/work-items/RE-005-i3912-hip3-pretty-newtypes
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/lane29/h5
bash "$d/build.sh" work/lane29/h6
python3 -B "$d/census.py" --builds work/lane29/h5 work/lane29/h6
python3 -B "$d/census.py"
```

To regenerate, append `--write` to the two-build comparison and refresh
the manifest. Initial registration on an unregistered base uses
`python3 -B "$d/register.py"` followed by `make catalogue`.
