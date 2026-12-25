# RE-001 #11358 · Referrer tree drain across separators

Foundation / node runtime. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8a709641a40a9cf3a46b6ffabf6b82976b4a1541. Static only.

## Evidence

Change types: non-ui

Proof of change: Sibling i11358-referrer-map-glue binds the two Rust
drop loops. This packet follows the shared cursor across calls into
dying_next and compares the combined sequence of attempted value drops
and node releases against recursive in-order traversal with post-order
node disposal. It includes the CLI tree arm reached at 0x273bc95 and
the cleanup continuation of its value drop, with the CLI caller itself
outside the simulation.

Observed ELF VAs, exclusive ends, text file offset VA minus 4096.

* 247cc70..247cd3b builds iterator state at rsp+32. Null root gives
  tag and count zero. Otherwise the front starts with tag one,
  null cursor, root and height. The back is initialized in parallel.
  Calls at 247ccd1 and 247cd09 pass the same state pointer.
* 2441cc0..244206a decrements remaining at +64 before returning a
  handle. First descent follows +848. A leaf returns its old slot
  and saves the successor. At exhaustion 2441ec0 reads the parent,
  loads the 16-bit edge index at +844 and frees the child. Comparing
  with parent length at +846 skips ancestors whose last edge was
  just drained. For separator i, 2441d23 selects +856+8*i, the right
  subtree. Its leftmost leaf and slot zero are saved before exposing
  the separator to the caller at 2441f61..2441f7d.
* On count zero the front tag clears. The remaining spine is released
  from leaf to root using 848 then 944 bytes and flags zero through
  64df4a0 resolving to 635de30. A null tree releases nothing. An
  allocated empty leaf releases 848 bytes.
* LSDA routes 247ccfe to 247cd20. Guard 2433140..243319f reads the
  advanced state. Both loops call 24389b0 on node+8+56*slot.
  In the two-leaf example, failure at ordinal four releases the left
  leaf before guard disposal of the parent value. Failure at ordinal
  five starts guard disposal in the right leaf. Neither repeats the
  failing row. Both reach Resume with the original exception token.

## Reproduce

Test results: Repository root, Python 3.12.3 with assertions, Capstone
5.0.7 x86-64 Intel. The first command pair checks the assumed pad
against the exception table. The sibling storage reader authenticates
the target, decodes FDE extents and resolves relative slots.

~~~sh
d=research/work-items/RE-001-node115-snapshot-selection
q=$d/i11358-referrer-unwind-ownership
python3 "$q/replay.py" | diff -u "$q/trace.txt" -
p=$d/i11358-referrer-tree-drain
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes all three bodies with instruction
bytes, FDE headers and hashes, both boundary traces, per-shape results
and seven rejected single-instruction mutations. These change the
right edge, parent index, internal size, remaining count, both loop
strides separately and the equality edge. One attempts an absent
field on a released node, two reach the unexpected call at 2442053
and four disagree with the expected events.

## Implementation and limits

583/583 cases agree. Twelve shapes include uneven siblings and two
65-row layouts. Every shape through 143 rows covers normal return and
each possible single failure. The 431-row shape covers normal return
and eleven selected failures around subtree boundaries. The simulation
visits 49/50 parent, 26/26 guard and 154/225 iterator instructions.
Counts exclude mutations. Synthetic small trees test the helper only.

This is a restricted scalar data-flow model over decoded instructions.
Memory cells represent fields, with small unsigned counts and indices,
poison placeholders for unused stack words and opaque value and free
calls. No captured code runs. No second unwind, allocator internals,
deep unrolled descent, real snapshot, new Rust comparison, masks,
registration bytes or gate claim. Next bind the tree builder's actual
split and parent-edge writes to these cursor inputs.
