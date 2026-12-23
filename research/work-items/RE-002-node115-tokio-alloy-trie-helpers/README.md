# RE-002 · Alloy trie cleanup and wrapper links

All 18 complete FDEs match **4,881 / 4,881 bytes** after a static link
constrained by the layout of Linux x86-64 node #115. The sole input ELF is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
There are no excluded fields in the linked comparison. The 18 previous
registrations at `dac1f458075ca8aae2ac083dd870412e2e45ad48` already matched
4,583 bytes. This adds 298 equal bytes without claiming additional coverage
of the executable. The [ten earlier links](../RE-002-node115-tokio-alloy-trie-link/README.md)
are disjoint.

| Compiler role | FDE starts | Bytes per FDE | Fields per FDE |
| --- | --- | ---: | ---: |
| FnOnce atomic release | `1434b30`, `1447580` | 21 | 1 |
| Arc drop_slow | `1437150` | 61 | 2 |
| HashBuilder drop | `143a860`, `4356260`, `5bd0470` | 501 | 13 |
| AddedRemovedKeys drop candidate | `4354650`, `5bd0390` | 126 | 2 |
| AddedRemovedKeysTracking drop candidate | `143aa60`, `43574d0`, `5bd0670` | 48 | 2 |
| Option of ProofRetainer cleanup | `143aa90`, `5bd06a0` | 513 | 9 |
| Alternate Option of ProofRetainer cleanup | `4357cf0` | 497 | 9 |
| alloy-primitives keccak256 wrapper | `1435bd0`, `144aca0`, `467eee0`, `5bd6a30` | 339 | 7 |

All addresses are hexadecimal. [input.bin](input.bin) gives 4,494 raw
matches before linking and 4,449 equal bytes outside the 108 compiler
fields. The [link report](links.json) includes candidate sets, raw
differences, compiler relocations, inferred destinations and controls.
[linked.bin](linked.bin) consists of the actual rust-lld output sections.

## Inputs and inference

Seventeen sections use unplaced release-control objects from the
[storage build](../RE-002-node115-tokio-alloy-trie-storage/README.md).
The alternate writer emits the same selected instruction bytes and
relocation shapes. The 497-byte comparison uses the original unplaced
model 7 from the pinned [revm-rand packet](../RE-002-i11389-revm-rand/README.md).
That model is reused from its archived object census. The two local runs
rebuild the storage objects and relink that archived model.

The checker replaces every candidate operand with 00 and then ff before
forming address sets. Both passes give identical sets. Four matching
HashBuilder bodies each have a mutually nearest retained-proof cleanup.
Three groups have consecutive 16-byte-aligned builder, tracking and
proof drops. The fourth has the 497-byte alternative. Its two outgoing
drop references select the nearest compatible 126-byte and 48-byte
bodies. A nearest-match rule also selects one of the two matching Arc
bodies for each guard and builder.

These rules depend on code locality. The 48-byte pattern occurs 119 times.
Its exact Rust type and the concrete guard types remain unresolved.
The four wrapper copies use one independently identified panic descriptor
with the compiler's keccak-asm source suffix, line and column. Slot lookup
uses the same digest-checked external anchors and ELF dynamic relocation
tables as the [earlier link](../RE-002-node115-tokio-alloy-trie-link/README.md).
The method places compiler bytes under the observed layout. It gives no
credit for the implementations at those slots, general type equivalence
or a reconstructed whole ELF.

## Offline replay

From the repository root, set `c` to the five-archive directory described
in the storage packet. Use its Cargo cache requirements, Rust 1.95.0 with
rust-lld 22.1.2, GNU as, Python with assertions enabled, Capstone and
pyelftools. Existing independent storage build directories may also be
passed to `check.py` directly with a fresh output path for each link.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-helpers
s=research/work-items/RE-002-node115-tokio-alloy-trie-storage
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/alloy-helpers.XXXXXXXX")
for k in first second
do
    python3 -B "$s/build.py" --archives "$c" "$out/$k"
    python3 -B "$p/check.py" "$out/$k" "$out/$k-link"
done
cmp "$out/first-link/normal/normal" "$out/second-link/normal/normal"
```

[offline.log](offline.log) records both independent checks. The shifted
link invalidates all 108 operands. Exchanging the two Arc references
invalidates the five corresponding call sites while preserving all
unrelated fields. The exact comparison rejects every byte flip and 36
shifted FDE starts. Neither the node nor any probe or linker output is run.
