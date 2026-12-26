# RE-001 #3906 · What occupies the 32 bytes in the inner maps?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e558ef9e57044b574eaedf34351c5647cdc0fb97. ELF VAs, ends exclusive.

A destructor can establish the size of a ring allocation without
distinguishing the key from the value. The two existing models reproduce
outer operations with different inner stand-ins. Their users distinguish
**32 bytes of key** in one case and **32 bytes of value** in the other.

| Original witness | User traced here | Key bytes | Stored value bytes |
|---|---|---:|---:|
| [Pair](rows.rs), first map, 20 + 12 | `vks` reached from 0x5988230 | 32 | 0 |
| Same pair, second map, 20 + 0 | `hvs` reached from 0x5988230 | 20 | 0 |
| [Row](../RE-001-node115-l1map-insert-cleanup/insert.rs), 8 + 8 | replacement result in 0x2a89500 | 8 | 32 |

These are in-memory splits for specific paths. The two original comparison
models are unchanged. Zero storage does not imply absence of a wire value.

## A 32-byte key occupies the entire row

The [outer visitor](../RE-001-node115-l1map-rmp-visitors-vote-actions/README.md)
already matches 0x5988230 with representative type parameters. Its
0x5988301 reference names VoteGlobalAction. It calls 0x4a5f2b0 at
0x5988370 and the [tagged constructor](README.md) at 0x59884d4.
Both drop a pair at row +240 in a 304-byte stride (0x59885d2,
0x4db4a72). The first map's tree cleanup at 0x5b12cb6 calls 0x51e48d0.

The individual [32-byte reader](../RE-005-i3912-l1map-rmp-visitors-2/README.md),
[20-byte reader](../RE-001-node115-l1map-hinted-rows/README.md) and
[bulk constructors](../RE-001-node115-alt-l1map-bulk/README.md) have prior
comparisons. The discriminating evidence is their binding to **these
two fields** and which bytes survive the second read.

| Duplicate name load | Field call | Map visitor call | Key name | Constructor call |
|---|---|---|---|---|
| 0x4a605fd `vks` | 0x4a5f57e → 0x4b6b7f0 | 0x4b6b925 → 0x596de30 | BridgeValidator | 0x596dfa1 → 0x4dba990 |
| 0x4a60572 `hvs` | 0x4a5f4b5 → 0x48d96f0 | 0x48d9825 → 0x59804d0 | ColdHardVoter | 0x5980646 → 0x4dba260 |

The two duplicate branches test stack +0x50 and +0x70. Their fallthroughs
lead to the field calls. On successful reads the visitors preserve two
16-byte lanes or one lane plus a dword across a call to 0x4c0d500, test
tag 9 and form the whole row from the preserved bytes. The adjacent-key
tests at 0x4dba9d9 and 0x4dba2a9 compare both parts, advance by 32 or
20 and combine both equality masks. A first key restricted to bytes
0..19 would miss differences in the last twelve bytes.

## A 32-byte value follows an eight-byte key

The [insert comparison](../RE-001-node115-l1map-insert-cleanup/README.md)
established the 56-byte outer value and the two cleanup targets at
0x3ce3638 and 0x3ce364b. Both deallocate rings in units of 40 and
call 0x39077c0 on the tree path. The [cursor study](../RE-006-node115-variant-cursor/README.md)
identified 0x35bd800 and its callers, and a [separate reply reader](../RE-004-bole-user-reply-115/README.md)
already establishes the 8 + 32 split in its own path.

Here 0x2a897f1 passes the outer map at RBX+0x6f8 and result at stack
+0x138. The branch to 0x2a899d6 copies the prior result to stack +0x20.
The later lookup at 0x2a89cec passes RBX+0x670 through slot 0x64e6498
to 0x369a210, which reads +0x88. These are the same outer map base.
A missing row may use the lookup's fallback. No assumption that the two
keys always match is needed.

The selector saved from ECX at 0x2a89519 contributes
`d = (selector & 1) << 4` on both lookups. The old ring hit at
0x2a89b87 reads a qword at `base + 40*i + 8 + d`. The old tree hit
at 0x2a89c67 reads `node + 32*i + d`. The ring key comparison at
0x455b820 reads the first qword, and 0x35bd825 compares a separate
qword in the tree. At 0x2a89d66 and 0x2a89d74 the two address
calculations recur, joining at 0x2a89d88 for the same selection.
The two qwords feed an unsigned absolute difference at 0x2a89d97
and a subtraction clamped to zero at 0x2a89da7. An eight-byte
value cannot accommodate the second selected qword.

## Scope and replay

[layout.log](layout.log) preserves the checked slices. [layout.py](layout.py)
decodes from FDE starts and checks selected blocks, names and destinations.
The result does not identify every field in the 32-byte value, prove a
specific zero-sized Rust type, recover all routes or add byte coverage.
The checks do not run the binary. Tested on macOS arm64 with Python
3.14.5 and Capstone 5.0.7. Run from the root. Fifteen single-byte controls
challenge names, calls, key comparison widths, addressing and selection.

```sh
p=research/work-items/RE-001-node115-l1map-tagged-rows
python3 -B "$p/layout.py" | diff -u "$p/layout.log" -
python3 -B -m unittest discover -s tests -p test_l1map_nested_layout_115.py
```
