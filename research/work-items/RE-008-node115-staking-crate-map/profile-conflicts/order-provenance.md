# Native profile-map order and competing errors

RE-008, staking / validator lifecycle. Target: Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses; ranges are half-open. This is a
static, independently authored explanation of the order used by the profile
collision checks. HLX's published #113 registration research supplied context
for the investigation; it does not establish these #115 collision semantics.

## Observed traversal and producer

The wrapper at `0x3c3a700` reads the profile map at state `+0xd0`. The first
word's `0x8000000000000000` sentinel selects the tree representation; the other
path reads a ring header with capacity, pointer, head and length. The ring
path emits its two physical segments in forward logical order, using row
stride `0x70`, key offset `0`, and value offset `0x18`
(`0x3c3a9e9..0x3c3aadf`). The tree path calls `0x37c8560` at `0x3c3aaf3`.
That iterator descends through the leftmost children, advances leaf slots,
and visits parent/right-subtree successors. It returns separate key/value
pointers: node `+0x3d0 + 0x14*i` and node `+8 + 0x58*i`.

The registration arm of `0x3c3d480` passes state `+0xd0`, the validator key,
and the validated profile to `0x3cdd700` at call site `0x3c3d96f`. Its small-map
path calls `0x4554cb0` at `0x3cdd807`. This is a binary search over complete
20-byte keys, including wrapped ring segments; comparisons use the imported
`memcmp` slot `0x64dfb50`. It returns a found/missing discriminator and a
logical index or insertion point. On a missing key below the promotion
threshold, `0x3cdd8f6` passes that index to `0x4549ea0`, called at `0x3cdd8ff`.
The insertion helper shifts a prefix or suffix through `0x4577ce0`, increments
the length, and writes the full row at that logical index
(`0x4549f62..0x4549fa0`). It does not append in registration arrival order.

The same producer demotes trees with fewer than 32 entries and promotes a
ring on a missing key when its length is at least 64. Demotion calls
`0x3db1470` at `0x3cdd7ac`: it consumes the forward tree iterator `0x39089d0`
and writes successive rows to consecutive `0x70`-byte output slots
(`0x3db1586`, `0x3db1664..0x3db166b`). Promotion calls `0x3894aa0` at
`0x3cdd85a`; that helper has separate row-preparation paths before its tree
builder. The inspected small-sort path, `0x4374120`, compares full 20-byte keys
and shifts the preceding rows when the current key compares less. The larger
preparation/sort path and bulk-tree construction helper are not closed by this
note.

| Observed role | Complete FDE range |
| --- | --- |
| Profile wrapper | `0x3c3a700..0x3c3adf5` |
| Lifecycle caller | `0x3c3d480..0x3c3f412` |
| Profile-map insertion | `0x3cdd700..0x3cddd4a` |
| Ring key search | `0x4554cb0..0x4554e77` |
| Ring indexed insertion | `0x4549ea0..0x4549fde` |
| Ring row movement | `0x4577ce0..0x4577f16` |
| Borrowing tree iterator | `0x37c8560..0x37c877c` |
| Tree-to-contiguous conversion | `0x3db1470..0x3db1790` |
| Consuming tree iterator | `0x39089d0..0x3908d7a` |
| Ring-to-tree conversion | `0x3894aa0..0x3894c2e` |
| Small key sort | `0x4374120..0x43742c6` |

## Consequence for the owned model

**Premise: the native collection is a valid sorted map with unique 20-byte
keys.** Under that premise, both traversals visit ascending unsigned bytewise
validator keys, matching `BTreeMap<[u8; 20], _>` iteration. The recovered
search/insertion chain supports this premise and preserves it on the inspected
small-map insertion path. This is not a claim about arbitrary malformed ring
contents, all checkpoint constructors, or complete collection-helper closure.

The existing [base map source](../../../../src/node115-base/src/l1_map.rs)
uses the same sorted ring / tree model. Supporting prior packets cover the
[exact ring search](../../RE-009-quantities-map-entry-115/README.md), the
[same tree iterator](../../RE-009-node115-root-slot1-tree70/README.md), and
[entry operations](../../RE-001-node115-foundation-l1-map-byte-matches/README.md).
Those records provide bounded evidence; their own exclusions remain in force.

## Per-row error precedence

The wrapper skips the caller's own validator row (`0x3c3ab38..0x3c3ab43`).
Within each other row it checks the two signer/validator cross-collisions
first (`0x137`, `0x3c3ab6d..0x3c3abc1`), then equal IP
(`0x133`, `0x3c3abc1..0x3c3abcb`), then equal signer
(`0x134`, `0x3c3abcb..0x3c3ac0a`). A failure returns immediately. The separate
state `+0x1e8` signer-membership check follows the whole profile scan.

For a concrete competing-error witness, let `A` and `B` be valid existing
validator keys with `A < B` in full 20-byte order. Their distinct global IPs
are `I` and `J`. Their signers are distinct from each other, both validator
keys, and a new caller `C`. Primitive profile validation succeeds, `C` is
neither existing key, and the retained-signer map has no matching key.

| Candidate signer / IP | Error at row A | Error at row B if reached | Result |
| --- | --- | --- | --- |
| `B` / `I` | IP collision, `0x133` | Cross-collision, `0x137` | `0x133` |
| `A` / `J` | Cross-collision, `0x137` | IP collision, `0x133` | `0x137` |

Thus checking every cross-collision globally before checking any IP would
change the first result. The owned implementation must preserve both key
order and the checks within each row. Keys differing only in their final
byte are useful controls against truncated-key ordering.

## Inspection and limits

GNU objdump 2.44 was used with `-d --no-show-raw-insn` and the table's start/end
addresses, for example:

```sh
objdump -d --no-show-raw-insn \
  --start-address=0x3cdd700 --stop-address=0x3cddd4a \
  artifacts/node/115/hl-node
```

The full ELF SHA-256 was checked, and all 11 range pairs were checked against
the intersection of `elf_index.unwind_index` and
`fde_extents.eh_frame_records`. These bounds identify retained FDEs, not a
claim that every helper dependency is recovered. No target instructions were
executed or emulated for this note. It supplies the order rationale for the
profile-conflicts evidence and regression cases; it requests no completion
gate or native runtime-equivalence claim.
