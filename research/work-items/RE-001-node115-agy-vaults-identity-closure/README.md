# RE-001 #3925 · Vaults and subaccounts on node #115

Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The registry audit covers the 272 functions in the [binary inventory](../RE-001-node115-vaults-binary-inventory/README.md).
It replaces the prior 249-function snapshot. All four existing gate flags
are unchanged. The target is read as data and never executed.

## Scope and findings

| Check | Result |
| --- | --- |
| First-party functions | 272 identical extents in the binary inventory, pinned table and live vaults registry |
| Code | 404,655 of 404,655 bytes equal after placement, no masks or overlaps |
| Referenced code | 939 registered targets from the call and address checks, 64 registered GOT code targets |
| Data | 449 read-only, 200 relocation read-only and 6 writable addresses covered |
| Vtables | 2 distinct registered code destinations |
| Unwind records | 272 first-party and 4 dependency windows with equal verdicts |

The comparison now reads current owners. It no longer undoes the
[25 agreed changes](../RE-001-node115-function-owners/agreed-vaults-moves.tsv).
It checks the complete ordered address and size list against inventory.tsv
and the set of first-party starts against the live registry, then verifies
each window ID, exact FDE bounds, body, and source hash. The final four
[reader placements](../RE-001-i3925-vaults-enum-readers/README.md)
retain their earlier sources. The relationship reader at 0x1df1b70 was
the remaining inline owner change in moves.tsv.

The new data witnesses come from decoding the 272 bodies with Capstone
5.0.7 in x86-64 mode. For each RIP-relative memory operand, add its signed
displacement to the end of the instruction and follow a GOT RELATIVE slot
where present. Keep the first witness per section and destination in
ascending function and instruction order. The verifier checks all 655
addresses against data.tsv and reads each four-byte displacement from
the target. The inventory replay checks both decoders, calls and unwind
ledgers. The audit additionally scans for transfers to known starts.
Address-taken functions can contribute to the code count.

## Reproduce

Run at repository root with Python 3.14 and Capstone 5.0.7 for the inventory.
The closure verifier itself uses the standard library.

```sh
V=research/work-items/RE-001-node115-vaults-binary-inventory
P=research/work-items/RE-001-node115-agy-vaults-identity-closure
python3 -B "$V/inventory.py" --check
python3 -B "$V/measure.py" --check
python3 -B "$P/verify.py" --self-test
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the inventory checks, the registry audit
and eight rejected mutations. The prior audit covered 400,756 bytes and
657 data addresses. Its counts are preserved in Git history.

## Limits

This is the repository's placement-based comparison. Some windows rely on
target-observed operand bindings and some reuse one compiled body. Registered
targets and covered addresses do not prove the recursive [operand content](../RE-001-node115-vaults-operand-content/README.md).
The list retains the eight weak assignments under the inventory's R7 rule.
[Clone and one-key writer findings](../RE-001-i3925-vaults-clone-receivers/README.md)
are pending ownership reconciliation. The six undecided subaccount and
distribution action wrappers are outside this list. This audit makes no
claim of complete source recovery or whole-node equivalence.
