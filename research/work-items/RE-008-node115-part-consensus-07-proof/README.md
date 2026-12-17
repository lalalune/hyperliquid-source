# RE-008 #3926 • owner tree candidate extraction

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker part-consensus-07 extends the flat-only analysis in
[owner history key difference](../RE-008-node115-owner-history-key-difference/README.md).
The dependency-free Cargo package uses std. Its lib.rs selects flat 32/80-byte
histories, advances two owner words and models the 112-byte flat difference
through 20 rows. Its tree.rs reverse selectors use other layouts. The new
`tree::owner_tree_candidates` covers the forward tree input to the owner
collector before either sort path. It returns ordered candidates with repeats.

## Observations

The call at 0x2af7435 reaches 0x2af6580, which calls 0x24b7700 at
0x2af6ff9. Negating state+0xe58 overflows only for bit 63 alone.
That path takes the root at +0xe60 and height at +0xe68. A null root
leaves count zero, otherwise +0xe70 supplies it. The descriptor passes via
0x451d9a0 to 0x3dc9ec0. Both the initial and repeated non-flat calls
(0x3dc9f23 and 0x3dca103) reach 0x37c8560. The outer call at 0x24b789f
applies the later exclusion stage.

0x37c8561 checks remaining before decrement. First descent follows +0x4b0.
At exhaustion the iterator follows parent +0 and reads the child's u16
slot at +0x4ac until below parent count (+0x4ae). The separator contributes
a row. The saved successor descends through +0x4b8 + 8*i then child zero.
Leaf advancement uses i+1. At 0x37c8721..0x37c8739 RAX points to
node+0x3d0+20*i, RDX to node+8+88*i. **Both collector sites read RDX**,
16 bytes at +0x3c and four at +0x4c. Thus candidate i occupies
[node+0x44+88*i, node+0x58+88*i). The two 20-byte fields serve distinct roles.

## Inference and limits

We interpret RAX as the ordering key and RDX as its value. Eleven value
slots end at the ordering array. The safe offline projection checks links
and lengths on visited paths and defers successor descent until requested.
Errors for malformed images are local safeguards. Native panic behavior,
prefetch timing, sorting above twenty, allocation and integration into a
complete result remain open. No compiler identity or new registered bytes.
0x37c8560 already has a foundation rust-alloc window (540 bytes).
0x2af6580 remains an unmatched 3020-byte producer. No masks or gate changes.

## Evidence

Change types: non-ui

Test results: Run from checkout root on Boat with Python 3, pyelftools,
Capstone 5.0.7 and Rust 1.95.0. The submission records the exact commit.
Both profiles pass 14 tests each.

```sh
p=research/work-items/RE-008-node115-part-consensus-07-proof
s=src/node115-execution-history-selection
python3 -B "$p/verify.py" >work/c07-replay
diff -u "$p/offline.txt" work/c07-replay
cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --release --locked --offline -j2 --manifest-path "$s/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier reads six PC-relative FDE ranges directly,
checks instruction coverage and immediate jump destinations, and records
seven direct calls. It constructs a full leaf from decoded operands and
compares 220 bytes with the compiled Rust projection. A one-bit change
to the stride breaks the array boundary. A truncated count fails in Rust.
Integration tests cover prefixes 0 through 11 across a separator, excess
length, null root and a wrong child slot. Only independent Rust runs.

Runtime logs: [Static replay](offline.txt) and [filtered Cargo output](tests.txt).
