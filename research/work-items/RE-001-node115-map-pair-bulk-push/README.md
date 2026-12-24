# RE-001 #3906: bulk loading of maps whose value holds two L1Maps

Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Foundation maps, `alloc` library
code. Static comparison: nothing captured or built is run. Question: which row types and build reproduce the open
`NodeRef::bulk_push` functions that free two small maps per dropped row? The method continues
[RE-001-foundation-dual-loader](../RE-001-foundation-dual-loader/).

**Result.** Two compiled functions equal three complete FDEs outside the relocation fields.

| Window | Bytes | Raw equal | Outside fields | Fields | Direct caller (`BTreeMap::from_iter`) |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x355f380..0x35600ca` | 3,402 | 3,270 | 3,266 / 3,266 | 34 | `0x388aeb9` in `0x388ade0` |
| `0x3566f30..0x3567c7a` | 3,402 | 3,270 | 3,266 / 3,266 | 34 | `0x3890299` in `0x38901c0` |
| `0x356d9c0..0x356e99f` | 4,063 | 3,919 | 3,915 / 3,915 | 37 | `0x38872fb` in `0x3887210` |

The unwind records (frame program, personality, exception table) are equal, every constant they name has equal bytes (panic
texts and `node.rs` locations, pointers followed through `.rela.dyn`), and each compiled symbol has one destination. The first two
windows differ only in the iterator drop they call on unwind (`0x34ab7a0`, `0x34ac210`), itself a duplicate.

## Observations

| | `0x355f380`, `0x3566f30` ([digest.rs](digest.rs)) | `0x356d9c0` ([address.rs](address.rs)) |
| --- | --- | --- |
| Source row | 96 bytes | 144 bytes |
| Key in the leaf | 32 bytes at `+0x2c0 + 32*i` | 20 bytes at `+0x530 + 20*i` |
| Value in the leaf | 64 bytes at `64*i` | 120 bytes at `8 + 120*i` |
| Leaf, inner node | 0x430, 0x490 bytes | 0x610, 0x670 bytes |
| First map in the value | `+0`, buffer rows of 104 bytes | `+0`, buffer rows of 72 bytes |
| Second map in the value | `+32`, buffer rows of 96 bytes | `+40`, buffer rows of 24 bytes |
| Trees of the two maps | leaves of the 32- and 20-byte key with 72 bytes | leaves of 0x328 and 0xe8 bytes: 72 and 20 bytes per row |

Each map starts with a word: `i64::MIN` selects a tree, any other value is the buffer capacity.

When a duplicate key is dropped, `0x355f380` takes the first tree apart in place by calling `IntoIter::dying_next` (`0x3909890`), and
the second one by one call of its complete drop (`0x3932fd0`, 845 bytes, which contains its own iterator step). `0x356d9c0` takes
both apart in place, through `0x390eca0` and `0x390e190`.

## Inference: who else reads the trees decides how they are dropped

`dying_next` stays a separate function only if a second function uses it. Then the drop of the tree is small and is imported into
`bulk_push`; otherwise the drop contains the whole step, is too large to import, and is called. So the digest-keyed tree and both
trees of `0x356d9c0` have a second user in the node, and the address-keyed tree of `0x355f380` has none in reach. The probes give
exactly those trees a second by-value reader (`walk`). Giving the fourth one a reader too (control `second`) yields 3,125 bytes.

`address.rs` needs the ThinLTO import limit 120; at 100 the small drop of the second map stays a call (3,920 bytes). That limit is a
way to get the inlining decision, not a setting known from the node. Other codegen-unit counts give 3,244 and 5,108 bytes for the
first probe, 3,632 and 5,654 for the second.

Keys, payloads and the by-value readers are stand-ins. A match fixes sizes, offsets, niches and drop order, not the application
type. In `0x356d9c0` the word between the two maps and the six words after them have no drop; their meaning is open. The callers of
the first two were matched with a digest-keyed `ValueState` ([RE-008-alt-vote-trackers](../RE-008-alt-vote-trackers/)), which agrees
with this layout but proves no name.

## Helpers

The functions called are compared with what the same probe compiled (`helper` lines in [offline.log](offline.log)). All are equal
outside their fields except two that run only on unwind or at the end of the source iterator: the whole-value drop `0x34a5a30` (276
bytes, 266 here) and the row iterator drop `0x3d63b90` (195 bytes, other operand bytes). All are registered elsewhere; this packet
registers no helper.

## Reproduce

```sh
p=research/work-items/RE-001-node115-map-pair-bulk-push
d=$(mktemp -d work/map-pair.XXXXXX)
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`census.py` rejects each changed byte outside the fields, both one-byte shifts and a truncated body, and requires that no other node
function of the same size matches. rustc 1.95.0, opt-level 3, overflow checks, ThinLTO. `objects.py` is the comparison code.

## Gaps

Not established: the application types, the placement of the two unequal helpers, the callers' callers, and the original
codegen-unit split. No gate changes.
