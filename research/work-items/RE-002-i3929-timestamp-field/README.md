# The timestamp field in the writer at 0x25ddab0

RE-002 / #3929, Linux x86-64 node 115, foundation, vendored-crates.
RE-002-node115-rmp-collection-fields follows the neighboring children
field from this caller. The owner table leaves the timestamp helper
unattributed. This record covers only the MessagePack specialization.

At 0x25ddcc4 the caller loads the word at r14+120 into rdx. The call at
0x25ddcd0 reaches 0x260f880. Named mode takes the nine-byte key from
0x5f15cf and calls 0x25e8750. Unnamed mode skips that operation. Both
successful routes write an unsigned integer through 0x25e9c70.
The caller's preceding field also uses that integer writer directly.

The probe adapts RE-009-node115-abci-rmp-f64-serialize-field and
RE-009-i3923-one-byte-f64 with a derived u64 newtype. Both occurrences
use the same name, allowing specialization. Cargo builds a static
library from local path dependencies and a path-only lock, without
inlining hints in the vendors. Changing timestamp to time alters
the length at +41 from nine to four. For each build the verifier resolves
the anonymous symbol to its actual object bytes before assigning a
stable label. It removes directory-dependent Rust symbol hash suffixes
after checking writer names. No instruction or relocation value is edited.

All 133 bytes outside the three fields agree, also 133/145 raw.
The operand at +33 is the literal, +55 and +80 are calls. Mutation
checks exercise all 145 positions. Both called writers are already
registered. The enclosing type and application owner remain unknown.

From the root with Python 3.11+, Capstone, indexed inputs, Rust 1.95.0
and its x86-64 Linux target, run

    python3 research/work-items/RE-002-i3929-timestamp-field/verify.py
    PYTHONPATH=tests python3 -m unittest test_timestamp_field_115
