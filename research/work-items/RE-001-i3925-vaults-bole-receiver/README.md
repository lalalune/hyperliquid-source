# RE-001 #3925 · Which state does 0x3694920 read?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ff77af51bc8. Offline interpretation only. Vaults, with an ownership lead for l1-shared.

## Observation

The vault amount calculation prepares RSI with the user row, R8 with the reserve
map at +0x58, and zeroes EDX and ECX before the direct call at 0x44a9687.
The user callback at 0x38e5d00 occupies the 0x811 table entry. It resolves user
rows through 0x369a210. The replay uses the callback's heap image for two more
operations, without rebuilding either map.

| #115 FDE | Inputs from that image | Observed result |
| --- | --- | --- |
| 0x3692f30 | User map, token, side | Raw shares at +8 or +24, zero on a miss |
| 0x3694920 | Same three plus the reserve map | Multiplies by +88 or +120 of the reserve row, scales by 10¹⁴ |
| 0x38e5d00 | Callback context with the same address and token | Amounts in reply words 1 and 3, or error 241 for a missing token leg |

The three functions select the same row even with unrelated keys on both sides
of token 7. Token 0 exercises the vault call's actual key. Eight layouts switch
the reserve, address and token maps independently between leaf trees and
wrapped rings. All 144 callback cases pass the existing heap and event checks,
including eight layouts for each of nine cases and two tokens. For each case
both share reads and both conversions run on the unmodified input. The interpreter
checks that the share reads leave the heap unchanged and that conversion writes
only in its 16-byte reply.

The operations are distinguishable. For shares 22 and 44 with indices 10¹⁴+3
and 10¹⁴−1, side 1 gives 23 while the callback returns 22. Side 0 gives 43
in both. Overflow returns error 3 in the conversion and clears just the affected
pair in the four-word callback. A missing leg returns zero in the conversion.
Four changes to side selection and row displacements are detected.

## Interpretation and limits

The [named MessagePack reader](../RE-001-node115-foundation-rmp-bole-rows/)
connects the 80-byte user entries and 40-byte token entries with User,
BoleToken and LegMap. Together these observations support a BOLE user-state
receiver for 0x3694920. Under R4 the best lead is l1-shared, following
[the decision for 0x3692f30](../RE-001-node115-first-party-wave9-consolidation/).
The latter attribution previously rested on its label. Neither body names a
file. The test establishes data interchange and arithmetic, leaving open whether
the original source declared a method on the user state or a helper with explicit
map arguments. No owner or gate changes.

The [callback interpreter](../RE-004-bole-user-reply-115/) substitutes the
parser, allocator, ring searches and divide. The
[vault interpreter](../RE-010-node115-vault-extra-term-vectors/) follows the
two ring searches and the divide on the target instructions. This does not run
the captured node or test live accounts.

## Offline evidence

Run at the repository root with Python 3.14. The log includes the full result
digest and the nine token-zero cases in the tree layout.

```sh
p=research/work-items/RE-001-i3925-vaults-bole-receiver
python3 -B "$p/verify.py" >work/vaults-bole.log
cmp "$p/offline.log" work/vaults-bole.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
