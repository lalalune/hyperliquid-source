# Where does the saved row end and the iterator begin?

RE-001 #3929, foundation / rust-alloc. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The dedup wrapper 0x1c5b150 advances the argument by 248
at +10 and calls 0x2828de0 at +17. Its saved item and the
iterator landing helper 0x2778c10 both shift by five then
triple to size a ring release. Both call 0x2448aa0, matching
the iterator's tree call at +262.

The [probe](probe.rs) reconstructs the cursor with allocation
base, front, capacity and end. At +30 it subtracts front from
end. The row index at +120 advances by 248 and the map starts
24 bytes in. Both release paths multiply capacity by 248 at
+297 and +394. The separate guard lets the normal path jump
to the allocator. A direct std iterator probe had emitted a
returning call there. The compiler body covers only the cursor.

The tree step takes an explicit output and forwards a snapshot
to an external function. Traversal and the opaque row fields
remain unresolved. Next compare the saved row producer with
the cursor's first live row.

Run python3 research/work-items/RE-001-i3929-dedup-row248-cursor/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 395/423 raw, 395/395 fixed, seven placements
and 423 mutations. No captured code runs.
