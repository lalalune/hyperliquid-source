# RE-001 · Option status messages with two slices

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The unknown-key and null-destination paths both call the status
constructor at `0x61cf670`. At `0x61cf688` and `0x61cf68c` it loads both
slice lengths. The second length determines whether two extra bytes
are needed. A nonempty key takes the branch at `0x61cf6e2` and the
little-endian word store appends a colon and space at the end of the
first slice. An empty second slice skips this store. A key consisting
only of spaces still has a nonzero length. The empty-key control invokes
the apply loop directly because the text parser rejects an empty key.

Run `python3 -B -m pytest -q tests/test_node_link_54630_115.py tests/test_parse_then_apply_wrapper_115.py`
from the repository root. The [offline evidence](offline.log) includes
the two calls, length checks and stores from Intel-syntax disassembly,
the focused replay and the packet verifier. This models construction
of the message. Reachability with a null destination in live calls
remains unestablished.
