# Does aux inspect a payload when writing the pretty value?

RE-001 #3929, foundation / vendored-crates. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

At 0x5670ba0 the wrapper moves rsi into rcx, loads aux from
0x92a5cb and jumps at +20 to 0x5084ac0. The entry never saves
the incoming fourth argument before the key call to 0x510d230.
On the normal return path it writes colon-space at +44 and null
at +81, then sets the formatter flag at +93. The two growth
calls both land at 0x5963a10. The entry produces a constant
value. The source type and the caller's underlying data remain
unknown. Only this 193-byte entry receives coverage.

The [probe](probe.rs) models unit output. The [build](verify.py)
appends a specialization to a temporary copy of serde_json 1.0.154.
It shares key formatting, reserves space for each literal in a
borrowed vector and ends the value with PrettyFormatter. Adjacent
records exercise shared output paths. Ordinary unit serialization
gave 196 bytes with a separate add and store after null. An equal
length true mutation fails at offsets 84 through 87. Next trace
the decoder to see whether it requires an explicit null.

Run python3 research/work-items/RE-001-i3929-pretty-aux-null/verify.py
from the root with Rust 1.95.0 for Linux x86-64. The offline build
uses ThinLTO and inline threshold 450. [Records](records.json)
show 172/193 raw, 169/169 fixed, six placements and 193 mutations.
No captured code runs.
