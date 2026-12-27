# RE-001 #3925 · Does 0x46dba10 belong to action-wire?

**Keep `vaults` under R7, weak. The defining component remains unproved.**
The function touches storage for five fields, reads four complete logical values and
constructs all five fields of a new `CreateVaultAction`. The distinction matters twice.
The old fee's presence is never read. The new action is element **one** of an enclosing
pair. R1 supplies evidence for the nested type without settling the owner of the function.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
from `provenance/artifacts.json`. Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`.
All addresses are ELF virtual addresses. FDE `0x12bcdf0` covers
`[0x46dba10,0x46dbb9f)`, 399 bytes, 105 instructions.

## Independent layout and observed flow

The struct calls at `0x28fb38c` and `0x53c434c` pass 17 bytes from `0x5ff9c4`
and `0x9250d9` respectively, both reading `CreateVaultAction`. Each computes
`5 − [tag < 1]`. Each field call pairs a literal and length in RSI/EDX with the
value address in RCX. [verify.py](verify.py) extracts both maps before inspecting
the entry. A third writer at `0x46c9450` pairs the keys with actual loads.
The two named writers are separate from this call chain and may share source.

At the entry, RDX is saved in RBP. All offsets below are hex. Stack offsets use
RSP after the prologue. The copy starts at stack +28.

| Key | Named field start | Input loads in the entry | Copy on stack |
| --- | --- | --- | --- |
| name | +10 | +20 length at 46dba2c, +18 pointer at 46dba41 if nonempty | +38/+40/+48 length, new pointer, length |
| description | +28 | +38 length at 46dba69, +30 pointer at 46dba72 if nonempty | +50/+58/+60 same pattern |
| initialUsd | +40 | low eight bytes of the 16-byte load at 46dbae3 | +68 via 46dbae7 |
| nonce | +48 | high eight bytes of that load | +70 via the same store |
| maxUsdcFee | +00 | only +08 at 46dbaae | +28 tag zero at 46dbad5, +30 payload at 46dbade |

Both string paths bypass allocation and use pointer 1 at length zero. The static
trace follows register definitions, spills, allocation results and `memcpy` arguments
for all four empty/nonempty combinations. With both strings nonempty the entry loads
56 of 80 inline bytes. The [standalone clone](../RE-010-i3912-action-traits-clone-debug/)
loads 64, including the full option at `0x5b5b596`. Both rebuild the two capacities.
The eight-byte difference is exactly the tag. Two inputs differing only in that word
give identical request loads here. No meaning is assigned to an absent option's payload.

At `0x46dbac6/ce` the entry also loads 16+4 bytes from the separate RSI argument.
It places them at stack +10 and passes that pair base in RSI at `0x46dbaf6`.
Only the first 65 bytes of `0x38d2ef0` are inspected, ending with the forwarding
call at `0x38d2f2c`. The [pair writer](../RE-009-node115-l1-create-vault-tuple-writer/)
takes the base in RDX, writes a count of two, uses the base for element zero and
passes base +18 to `0x46c9450` at `0x41d4dbc`. Hence +10 +18 = +28 independently
of the request stores. The latter writer reads the tag at `0x46c9470`. Zero takes
`0x46c95ca` past the payload load and fifth key. Copying the payload has no effect
on which fee gets written.

## Ownership decision and prior evidence

- [R1](../RE-001-node115-ownership-rules/rules.md) permits a whole-field **write**.
  A zero tag defines a complete absent option. Counting only input bytes would miss
  this evidence. The [type table](../RE-001-node115-function-owners/type-owners.tsv)
  gives `CreateVaultAction` to `action-wire` on the payload basis (T4 fallback).
  That makes action-wire a lead. R1 gives the outer type priority. The outer write
  builds a pair with a separate 20-byte value. No component-owned enclosing type
  is identified. Treating the pair as transient still leaves two input roles and
  no evidence that either is the declared receiver.
- The entry does more than a generic copy or release. R2/R2b and R3 have no
  demonstrated library, closure or base-crate basis. The [handler review](../RE-001-i3925-vaults-handler-owners/)
  already traced the non-state arguments and listed the six request offsets.
  Neither a Vault nor Exchange receiver is shown (R4). All nine RIP references
  are calls. No home source line or stronger published decision was found.
  Place and callers remain leads (R5/R6). The specific R7 ruling therefore stands.
- The live shard [vaults-3925-dec24.json](../../byte-windows/vaults-3925-dec24.json)
  registers `node115-i3925-ca-46dba10` under vaults. The [inventory](../RE-001-node115-vaults-binary-inventory/weak.tsv)
  still marks it weak. Earlier [layout observations](../RE-005-node115-vault-address-derivation/)
  and the [entry rebuild](../RE-001-i3925-vaults-create-address-entry/) remain separate,
  including the plain-description negative (102/105 instructions). This check adds
  the independent named-field comparison, full-clone contrast and outer-type test.
  No build, operand placement, masks, match credit or gate change.

## Replay and limits

Offline on Darwin arm64 with Python 3.12.14, Capstone 5.0.7 (x86-64 Intel detail)
and pyelftools 0.33. From the repository root after integration, or set R and W
to the absolute checkout and isolated packet paths respectively for a split replay.

```sh
R="$PWD"
W="$R/research/work-items/RE-001-node115-vault-create-dec27"
python3 -B "$W/verify.py" --root "$R" | cmp - "$W/offline.log"
(cd "$W" && shasum -a 256 -c MANIFEST.sha256)
```

The integrated verifier also defaults to its fourth parent. [offline.log](offline.log)
records six rejected alternatives on decoded operands or maps. The seventh is an
actual [Vault layout](../RE-001-i3925-vaults-clone-receivers/) from `0x28ba160`.
Its two string starts are +20/+38. Shifting by 10 aligns both but maps the first
scalar to `user_states` at +50, named through `0x293aa20`.

Analysis covers successful copies with the usual SysV preserved registers and
allocator/copy contracts. Error and unwind behavior, exact wrapper declarations
and the opaque callee's internals are outside scope. No captured code runs.
A source location belonging to this body or independent evidence of a declared
method receiver could resolve the remaining ownership question.
