# RE-001 #11358 · Referrer sorted rows into tree nodes

Foundation / node runtime. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 50a07c848f3b4a1272368381ae9bf32ff0fd70c0. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: Sibling tree-drain previously required synthetic prelinked
nodes. Here the append instructions themselves produce the links and rows.
The caller at 23b5ae5 passes root/height and a separate count, then packs
those three words into the return object. FDE 1cde9f0..1cdf6dc already
has a Rust allocation-library comparison node115-btree-row-maps-1cde9f0.
This checks the following transfers within that extent.

* Start at 1cdee2d with the selected 20-byte key at rsp+352, value
  head in rsi and 48-byte tail at rsp+192. Below eleven slots, store at
  +624+20*i and +8+56*i and increment the 16-bit length at +846.
* On full leaf, ascend via +0 until a non-full ancestor or null.
  At null allocate a 944-byte root, attach the old root at edge zero
  and increment height. In both cases build a new 848-byte leaf and
  enough unary parents to reach the attachment level. Three allocation
  calls use the same relative slot as the registered _rjem_malloc.
* The incoming row becomes the separator. No old median moves here.
  At 1cdf080..1cdf098 the edge at +856+8*i receives the new child,
  which receives parent and 16-bit index i+1 at +844. Follow last
  edges down, increment the shared count at 1cdf1a5 and resume intake.

## Reproduce

Test results: Python 3.12.3 with assertions, Capstone 5.0.7 Intel x86-64.
From repository root run

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-tree-growth
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt contains FDE headers, hashes, instruction bytes,
27/27 successful checkpoints and 8/8 rejected instruction changes covering
capacity, stride, old root and wrapper indices, new edge, index destination,
separator value and allocation size. At 144 and 1728 rows the new heights
are two and three with an empty last leaf. Independent recursive traversal
checks every key and value byte in order, every allocation once, non-root
backlinks, count, leaf depth, cursor and full nodes off the right spine.

## Limits

Static transfer model with small unsigned operands, distinct synthetic
pages, successful allocation and opaque lane patterns. One initialized
empty leaf, 1729 successive selected rows. The CLI uses this tree arm
above 64 retained rows. Smaller prefixes exercise construction. No
iterator filtering, exceptional paths, height eight, final redistribution,
captured execution, new compiled bytes, normalization or gate claimed.
Next verify the final right-spine repairs against drain inputs.
