# RE-001 #11358 · Right-border redistribution through consuming traversal

Foundation / node runtime. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a1c8816de88b97833bb7f50305ea428ca44ac5a4. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The sibling growth replay ends with possibly empty
nodes. The sibling drain replay used independently supplied fields. This
packet applies the remaining redistribution instructions and feeds their
actual fields into both consuming loops. At 1728 rows the last path
changes from lengths [1,0,0,0] to [1,5,5,5] with no new allocation.

Observed in FDE 1cde9f0..1cdf6dc after the call at 1cdf1c2.

* Starting at 1cdf1c7, follow the last child of each parent. At
  1cdf20d a length of at least five skips rotation at this level.
  Otherwise d = 5 minus that length. Reduce the left sibling from L
  to L-d, set the right length to five, shift existing right rows
  by d and copy d-1 trailing left rows to the front.
* At 1cdf308..1cdf47b replace the last parent separator with left
  row L-d and put the old separator at right slot d-1. Key and
  value travel separately as 20 and 56 bytes.
* For internal nodes 1cdf485..1cdf549 shifts the old right edges
  including the final edge, copies d edges from left starting at
  L-d+1 and resets all six parent pointers and 16-bit indices.
  The next iteration therefore sees the repaired subtree. The
  relocation table identifies both copy operations independently.

## Reproduce

Test results: Linux x86-64, Python 3.12.3 with assertions, Capstone
5.0.7 Intel x86-64, GNU readelf 2.42 -rW. From repository root run

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-tree-repair
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt records FDEs, bytes through ret, import
relocations, shapes and controls. Replay verifies the earlier drain
trace before composition. 95/95 prefixes pass occupancy, linkage,
ordered lane equality and allocation checks. These include every
length 144 through 215, exercising all six cases of internal right
occupancy zero through five with leaf occupancies zero through eleven.
115/115 consuming traces match ordered value attempts and post-order
release including twenty single-drop failure continuations.

At 145 rows the threshold mutation to four originally survived because
both affected nodes were below four. At 148 rows the last leaf has
four rows. All eight changes now fail, covering threshold, length,
stride, separator key and value, final edge, parent and child index.

## Limits

The small-field transfer model assumes successful disjoint allocation
and standard memcpy and memmove semantics. It resumes after iterator
cleanup and stops at the epilogue. The drain projection represents
opaque calls and synthetic single failures. No captured execution,
real snapshot, new compiled Rust, masks, registry extent or acceptance
gate. Attach to node115-btree-row-maps-1cde9f0. Next trace the pending
row and end sentinel before append, including iterator ownership on exit.
