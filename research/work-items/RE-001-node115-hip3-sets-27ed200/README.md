# RE-001 #3906 · HIP-3 sub-deployer sequence readers

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9da5207ed8. Can two callers of the
[sub-deployer builder](../RE-010-node115-sub-deployer-table-decode)
be reproduced with the same key type, including both fee spellings?

## Evidence

[users.py](users.py) checks ELF virtual addresses and half-open
.eh_frame extents. The HIP-3 field label at 0x5c891e is loaded at
0x1af73ff. A call at 0x1af500e reaches 0x1b56d40. In JSON, the field
list loaded at 0x1f6b4d9 includes sub_deployers. A call at 0x1f6a2b6
reaches 0x2d1c6e0.

| Access | Site | Visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| JSON sequence | 0x2d1c7d1 | 0x27ed200..0x27ed527 | 745/807 | 743/743 |
| MessagePack copied bytes | 0x1b57238 | 0x2811220..0x28115df | 884/959 | 883/883 |

Both reach 0x2da2f60. At 0x2811241 the hint cap is 32768 (1 MiB
divided by 32). The copied-byte counter references serde_core
de/value.rs 1096:17. Cleanup loads a tree at +8, advances 32 bytes
and calls 0x2447f90. The leaf count at +230 and 328-byte internal
nodes fit 20-byte keys.

The JSON row reader 0x1dd76e0 reaches 0x2cec1a0. Both variant paths
lead to the string visitor at 0x2ba5930. A nested call reaches
0x2bc6c60 and then 0x2ba4030. [offline.log](offline.log) lists the
paths, 17 outer spellings at 0x644d330 and eight nested spellings at
0x644d2a0. Each string is compared to the corresponding relocated
object string. Both jump tables agree by label offsets.

The two comparisons at 0x2ba59ee and 0x2ba5acb test setDeployerFees
and setFeeScale. They join at 0x2ba5ae6 and both successes write
9 at 0x2ba5aef. This independently confirms the
[alias seen in MessagePack](../RE-001-node115-foundation-rmp-user-sets).
The original canonical spelling is unresolved.

## Implementation and comparison

[The probe](src/lib.rs) adapts the MIT model in
[RE-007 dex.rs](../RE-007-node115-dex-registry-identity-batch-10/harness/l/src/dex.rs)
and adds the alias. Without it both outer visitors still qualify,
but the key string visitor has 821 bytes and a 256-byte name table.
With it the key visitor has 853 bytes and a 272-byte table. It and
the 389-byte nested string visitor compare equal outside fields.
Six codegen units originally gave a JSON candidate with the correct
807-byte length but 569 differences outside relocation fields. Eight
reproduce both outer bodies.

Two separate builds give zero raw matches, two relocation-qualified
bodies, 1629/1766 bytes raw and 1626/1626 outside 35 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. [census.json](census.json)
preserves hashes, destinations, CFI and 136 equal LSDA bytes.
Opcode, cap, tree offset and stride mutations fail. Redirecting the
builder passes masking but fails destination checks.

The two element readers, tree iteration, drop, vector cleanup and
growth also compare outside fields. No helper or sibling credit.
The builder is 476 versus 487 bytes. Next test a separate driftsort
consumer. Original type names, enclosing enum and set readers, full
data, vtables, CIE, personality and ELF identity remain open. No gate
change or action execution.

## Reproduce

Run from the root on Linux x86-64. The script prints versions and
checks two locked offline builds with rustc 1.95.0, ThinLTO and
overflow checks. Static only.

```sh
p=research/work-items/RE-001-node115-hip3-sets-27ed200
bash "$p/check.sh" >work/hip3-sets.log
cmp work/hip3-sets.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registry overlap

During review, e581b217f3 registered the same two extents as
`node115-dcopy-27ed200` and `node115-dcopy-2811220`. This packet
retains independent typed builds and alias checks only. The two
comparisons add zero windows or bytes to the catalogue.
