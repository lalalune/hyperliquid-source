# RE-001 #3914 · Indirect control flow in the L1 shared inventory

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `779746e9db8`. Static decoding and offline interpretation.
Question for the [923 owned functions](../RE-001-node115-l1-shared-binary-inventory/unwind.tsv)
of l1-shared: where do the 835 calls and jumps through pointers go?

## Findings

[sites.tsv](sites.tsv) records the instruction PC, transfer, target operand,
reaching definitions and result. All 835 sites are in 409 FDEs.

| Form | Sites | Finding |
|---|---:|---|
| Local register jump | 427 | 420 switch bases with 37,661 candidate cells |
| Call through a register loaded from a relocation slot | 249 | Five slots listed below |
| Call through the first field of a constructed object | 1 | On normal return the target is 0x3f46c20 |
| Other call or tail jump | 158 | 92 calls and 66 jumps at +0x18. Of these, 18 use the pretty writer and 140 use caller-supplied writers |

| Slot | Destination from .rela.dyn or .rela.plt | Calls |
|---|---|---:|
| 0x64df508 | memcpy | 178 |
| 0x64df4a0 | 0x635de30 | 42 |
| 0x64dfb50 | memcmp | 15 |
| 0x64dfad0 | 0x167d950 | 13 |
| 0x64df9f8 | bcmp | 1 |

The [earlier call table](../RE-001-node115-l1-shared-binary-inventory/calls.tsv)
lists 0x167d950 (DebugStruct field) only as address-taken. The 13 calls
are all from 0x27726a0. Eight calls from the global-vote selector
0x28b02b0 use the memcpy pointer loaded at 0x28b155f. In both digest-vote
copies, three separate RBX loads reach the same memcmp slot. Mutating
any one in the first copy to the valid memcpy slot breaks that agreement.

The exception to the +0x18 pattern is 0x38d7fab in l1/src/utils.rs.
Observe the sequence at 0x38d7f9b, which calls 0x4303420. That wrapper
calls 0x43032d0. This constructor stores the table address 0x64846a8,
48 payload bytes and the original eight-byte argument in a 64-byte
object. The caller loads RCX from its first word and calls [RCX].
The RELATIVE relocation at 0x64846a8 supplies 0x3f46c20. The interpreter
uses three opaque payloads for the call through 0x64e00b8 and supplies
successful allocation at 0x64df480. It stops at the indirect call.
The target frees a 64-byte object through 0x64df4a0 on its normal path.
Destructor is an inferred role. The allocating and payload helpers,
unwinding and the destructor body are outside this interpretation.

## Formatter dispatch

[writers.py](writers.py) follows all 158 remaining sites in 85 functions
using the offline interpreter. [writes.tsv](writes.tsv) records both modes,
including call PCs, exact string addresses, escaped text and destination.
The groups are 66 tail jumps writing an expected type, 18 tuple-style
formatters with five sites each and two writes from the Context formatter.
Changing the caller's writer address from 0x101 to 0x202 redirects its
140 sites without changing any strings. These are fixture values.
The actual writer at runtime depends on the caller.

In the 18 tuple bodies, setting bit 7 of the byte at formatter +0x12
selects a nested formatter. The table at 0x64078f8 has a RELATIVE slot
at 0x6407910 for 0x1686bd0. After a successful field, each writes a comma
and newline there. The closing parenthesis still uses the supplied writer.
The nested display calls are stubbed as successful and preserve their
formatter. The Context field helper is stubbed to mark the field as
written. The pass does not model formatting the inner values. Each
observed writer call is made to fail separately. All 262 runs propagate
the error and skip later writes.

## Reaching definitions and bounds

The analysis decodes each FDE completely. It follows branch and
fallthrough predecessors, includes landing pads as separate roots, drops
unreachable alignment padding and treats System V caller-saved registers
as clobbered by calls. A partial register write also kills a definition.
For switches, initially include every local candidate destination in the
FDE. Narrow the edges when a unique RIP-relative LEA feeds the scaled
signed load, add and jump. For a slot call each reaching definition
must be an eight-byte load of the same slot. The dynamic rows report
memory operands only. No target is inferred from a shared displacement.

[switches.tsv](switches.tsv) lists destinations in selector order, including
duplicates. Each cell is a signed 32-bit offset from its base. Stop at
the next referenced base, the end of the enclosing data window or the
first target outside the local instruction starts. The inventory's
[data window IDs](../RE-001-node115-l1-shared-binary-inventory/data.tsv)
supply the bounds via the generated catalogue. Two bases lack windows
and use the [four-selector BOLE checks](../RE-001-i3914-bole-access-115/).
Without window bounds, eight spurious trailing words also reach local
instruction starts. For example the next table at 0x5f47c0 would supply
an extra word to 0x5f4788. The lists bound the observed switch patterns.
Selector reachability and independent compiled placement remain open.

No normalization masks, new comparison windows, ownership changes or
milestone changes. Counts refer to the frozen ownership set. Import
names describe dynamic symbol bindings. No process addresses are assumed.

## Reproduce

Python 3.14.10, Capstone 5.0.7. Run from repository root.

```sh
D=research/work-items/RE-001-i3914-l1-indirect-115
python3 -B "$D/verify.py"
python3 -B "$D/writers.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

The default checks all three TSV files. Use `--write` to reproduce them.
[offline.log](offline.log) records the static checks and negative controls.
