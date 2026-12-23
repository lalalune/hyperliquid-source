# RE-002 #11363 and #3929 · Shared relocation-bearing objects

Does each comparison retired in `f188e18675e538c2f2cc7dc02e3900b472651099`
agree with the retained object and every dynamic destination? Linux x86-64
node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The input registry before the change is
`d84ba342be18272d1292c872d6188ffaecefb8be`. Replay used
`ad09a43daae7968257e53642b9a83bf38569deaf`. Addresses are ELF virtual
addresses. The new analysis is MIT.

## Evidence

Change types: non-ui

Proof of change: The registry removed 1,096 repeated comparisons by extent.
[bindings.tsv](bindings.tsv) pairs each withdrawn compiler input with its
surviving comparison. All 964 affected intervals are in `.data.rel.ro`.
They span 25,768 unique bytes and contain 1,128 R_X86_64_RELATIVE fields.
No object lost its comparison. The alternatives would add 28,936 bytes
if counted twice or three times.

The [replay](verify.py) checks the parent and child indexes and enumerates
the 12 changed shards. It rejects edits to the surviving rows. For each
withdrawal it requires a single retained record, two distinct source files
and equal section, extent and target digest. It authenticates the pinned
source files and compares both source slices to the entire target interval,
including all zero slots. No masks. Every recorded destination, type and
slot is checked independently against `.rela.dyn`. ELF section 23 has VA
`0x63f3c20` and file offset `0x63f1c20`. For the 718 objects from the
[vaults harness](../RE-001-i3925-vaults-relro/), the verifier also checks
the recorded consumer instruction bytes and signed PC-relative operand.

At `0x643aef0`, the [risk array](../RE-007-i3916-risk-serde-name-arrays/)
and the vaults harness each produce the same 48 bytes. The LEA at
`0x1df0b70` (`48 8d 15 79 a3 64 04`) resolves to that array. Its three
one-byte names at `0x5f66c5`, `0x5f6c93`, and `0x5f679b` read
`e`, `a`, `d` in that order. The two labels assign risk and foundation,
respectively. The comparison supports shared data. It cannot settle
exclusive ownership or prove that all referenced functions are equivalent.

Test results: Both runs reproduced the [ledger](bindings.tsv). Four
controls rejected an enlarged interval, a shifted address, a corrupted
source digest and a repeated source. The 44 conflicting component labels
and 97 conflicting dependency labels remain visible for review.

Runtime logs: [offline.log](offline.log) records static replay only. No
captured executable ran. No registry, gate or additional coverage claim.
The next step is to compare the callers behind divergent owner labels.

## Reproduce

Run at the repository root with Python 3 and Git containing both historical
commits. The verifier disables lazy object fetches. Use `--emit` only to
regenerate the ledger. The default checks it without writing files.

```sh
p=research/work-items/RE-002-node115-i11363-shared-relro
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
