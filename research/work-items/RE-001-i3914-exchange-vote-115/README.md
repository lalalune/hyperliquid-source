# Exchange vote insertion at 0x28b02b0 (#3914)

The #115 FDE ends at 0x28b1aa9 (6,137 bytes). The Rust function is
6,201 bytes. This is an extent mismatch with no caller byte credit.
The node and object have 30 and 29 LSDA site records respectively.

## Reproduce

From the repository root with the pinned node materialized and the test
dependencies installed, run this file's sibling `python3 verify.py` by path.
Add `--rebuild` on x86_64 Linux with Rust 1.95.0 to repeat two clean
ordered builds and one control. Cargo is offline. The verifier reads
the capture and object files as data and never runs the resulting programs.

The Rust inputs are the sibling global-vote-add-5378220 harness and
node115-alt-vote-ordering action definitions. See build.py for the exact
substitutions. Return the entire winner by value, put the key before the
digest in the inner call, project rows before counting and combine the two
filters. Inline count and the saturating sum. The control keeps the original
action definitions. Both produce identical **unrelocated caller bytes**.

| Helper | Node and ordered bytes | Original types |
| --- | ---: | ---: |
| Clone 0x2936420 | 4647 | 4675 |
| PartialEq 0x2937a80 | 2691 | 2685 |
| Ord 0x1d68ec0 | 3504 | 3512 |

Of 23 non-PLT direct helpers, 15 including these three agree over the entire
extent outside the object's four-byte PC32, PLT32 and GOTPCREL fields.
The verifier checks zero placeholders and reports differences over the
common prefix separately from length. This does not establish relocation
targets, jump tables, unwind equivalence or runtime semantics.

In records.json each call row gives node offset and form, object offset
and form, node destination (slot for indirect calls), and object symbol.
Pairing by instruction order gives 65 calls and 32 distinct destinations
with consistent repeated pairs. The memcpy slot is sometimes loaded into
r12 or r15. The verifier tracks preceding loads and register writes in
linear order only. This is a structural comparison, not a control-flow
proof. The four caller PC32 data references remain unplaced.

The roster and quorum implementation is a stand-in. Among the mismatches
are the digest insert at 0x2dc4330 (1,002 vs 996) and the quorum helper
at 0x28a9b70. No gate changes or dependency promotions are proposed.

The map combines the row access helper from RE-001-node115-alt-l1map-insert
with the vacant insertion from RE-001-node115-foundation-l1map-insert-inlined.
Removing the inline hint on iterator next follows the round-insert probe.
Together these changes reproduce the address insert (0x2dc6e60, 998 bytes)
and set collector (0x23495e0, 834 bytes) in the tracker build. Both have
prior evidence. Neither counts as a new window.
