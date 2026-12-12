# RE-002 · Distinguishing panic implementations with identical code

The [report](linked-comparison.json) isolates three symbol corrections
on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original [census](../RE-002-node115-std-census/census.json)
records several identical unlinked objects at each start. The first
listed symbol conflicts with the retained literal data in all three cases.

| FDE | First census name | Retained implementation | Equal bytes |
|---|---|---|---:|
| 0x1681de0 | core division overflow | core negation overflow | 17 → 25 |
| 0x1681e80 | core coroutine completed | core async fn resumed after panic | 17 → 25 |
| 0x5c9d1a0 | core LazyCell poisoned | std LazyLock poisoned | 19 → 29 |

The last row changes dependency attribution from rust-core to rust-std.
The first still has two indistinguishable Rust names for negation
overflow. Preserve their ambiguity. This packet is separate from the
ordinary same-symbol upgrades. No original census bytes were changed.

## Evidence and replay

[Rebuild](rebuild.py) loads the original Rust 1.95.0 sysroot archives,
verifies their hashes, then checks all nine listed compiler sections.
Require identical unlinked hashes and field geometry. Find each complete
message in .rodata and check the compiler file path, line and column
record where present. Bind the panic_fmt GOT slot through a separate
symbol anchor. Each first-listed message has no occurrence. The other
payloads and source locations yield one distinct linked byte string per
FDE before reading the three measured callers.

The [complete predictions](linked-code.bin) match all 79 bytes without
masks, compared with 53 before relocation. The seven separate eight-byte
binding perturbations changed eight bytes in aggregate. A separate
archive audit recovered the three original source hashes and checked
the target hashes and lengths. No finite placement receives credit.
The evidence establishes these addresses and message choices, leaving
whole dependency equivalence open. The node was never executed.

```sh
p=research/work-items/RE-002-node115-std-panic-alias-link
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
