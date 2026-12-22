# RE-012 #3911 · Which tree values reach server_is_node_ip?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bf0aa906413e5f939677e90712503e713629347f.
The supplied lalalune transport issue remains valid for identity. Main already
registers 0x5ab6df0 but still reports unequal connect and frame poll extents.
The [prior closure replay](../RE-012-node115-server-is-node-ip/README.md)
stubbed tree next with contiguous pairs. This packet interprets its actual
535-byte FDE on both timing paths through the existing closure harness.

## Observations

Within 0x4fc4e60..0x4fc577f the calls at 0x4fc51e3 and 0x4fc54e3
enter 0x5135060..0x5135277 under the read lock. Replay checks their
return PCs, steps the nested body including ret and restores the return
address for the harness dispatcher. RDI points to nine words initially
[1,0,root,2,1,0,root,2,71]. Word eight counts down before each yield.
Zero returns null RAX at 0x51350a3, with RDX ignored. For this tree
the front cursor starts null. Initialization follows child zero at +0x118
by height. At 0x5135160 exhausted leaves ascend via parent +0 and
u16 edge +0x110 until edge < parent u16 count +0x112. For an internal
hit the successor cursor descends via +0x120+8*i then leftmost children.
0x5135221 returns RAX=node+8+20*i and RDX=node+0xe4+4*i from the
yielding node even when the saved cursor already points into another leaf.

## Inference and limits

This fits in-order B-tree iteration with separate key and IPv4 arrays.
Synthetic root with one key, two five-key internal children and twelve
five-key leaves exercises two-level ascent at item 36. All returned pointer
pairs are checked against recursive fixture order. Rust independently inserts
descending keys and compares values in sorted order. Only AL and visited
count are compared to Rust. A miss requires the terminal null call.
The harness checks one unlock and restored lock word. Clock and duration
remain modeled, volatile registers are poisoned on hook exit except results.
No allocator provenance, real table producer, competing readers, panic
paths, height >=8, byte identity or new registerable window claimed.

## Evidence

From repository root with rustc 1.95.0 (59807616e), Python 3.12.3,
numpy 2.3.5, capstone 5.0.7 and pyelftools 0.32 run

```sh
bash research/work-items/RE-012-node115-i3911-b/replay.sh
(cd research/work-items/RE-012-node115-i3911-b && sha256sum -c MANIFEST.sha256)
```

Test results: result.log retains representative comparisons from 144 cases
and all four in-memory negative controls. Moving the value base by four
fails immediately. Selecting the left child instead of the right repeats
the first leaf after item six on both paths. Static offline only.
make doctor ran. make verify passed imports then failed on the existing
tools/elf_index.py packet digest mismatch. Full checks remain centralized.
