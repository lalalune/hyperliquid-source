# RE-001 #3914 · Nonce prefix expiry during agent maintenance

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. The l1-shared window covers the complete FDE
`0x3d97890..0x3d97a86` in linked virtual addresses. Static analysis only.

## Evidence

The call at `0x3be8475` reaches the index rebuild wrapper at `0x3ed33f0`.
Its call at `0x3ed3405` reaches this FDE. See the prior
[caller and floor analysis](../RE-001-node115-agent-erase-source/nonce-sweep/README.md)
for tracker offset 0xd8 and the two-day cutoff. The verifier checks both rel32
calls, the digest and the unwind extent. The FDE has no LSDA.

The first argument points to a vector with entry base at +8 and count at +16.
Rows have 64-byte stride. The deque occupies the first 32 bytes, with capacity,
buffer address, head and length in that order. The second argument points to a
reference to the unsigned floor. At 0x3d978ce and 0x3d979d5 the floor is read
only after the length test. The loop advances the wrapped head and decrements
length while the front is strictly below the floor. Equality stops it, including
when a later element is stale. Once a row empties, later survivors move forward
in order via four 16-byte loads and stores per row. The count is written at
0x3d97a5e. This applies to valid Rust deques only.

The name and source grouping are inferred. The independent Rust probe uses
IndexMap 2.7.1 with a 20-byte key and VecDeque of u64. A trimming helper takes
the floor by value and returns unit. Its caller checks emptiness separately.
In the source search at eight codegen units, returning the keep predicate
from the helper gave 483 bytes and putting the map_or loop directly inside
retain gave 470. The unit-returning helper gave 502. Eight units is a probe
layout choice, with no inference about the production CGU count. The window
includes the inlined nonce logic in Vec::retain_mut, attributed once to
l1-shared as in the [link collection pass](../RE-010-node115-agent-link-collect/README.md).

## Comparison

Two offline builds agree on the entire linked .text hash, symbol, body and
relocation records. All 494 non-relocation bytes match. The only raw differences
are two four-byte displacements at +0xd1 and +0xe5. The first is an indirect
call and the second loads RBX for the call at +0x1c3. Each compiled .rela.text
entry must be R_X86_64_GOTPCREL with addend -4 and symbol _rjem_sdallocx.
Both references resolve via the same R_X86_64_RELATIVE slot on each side.

| ELF | GOT slot | Destination |
| --- | --- | --- |
| Rust probe | 0xbc3e8 | 0x73050 |
| Node #115 | 0x64df4a0 | 0x635de30 |

The stripped target retains the dynamic relocations. Static operand kinds
are checked by instruction form and resolved slot. The allocator identification
is inferred from the pinned entry's size, flags and alignment tests and the
callers passing buffer, capacity times eight and zero flags. The verifier
checks the target entry prefix and the compiled symbol. Allocator internals,
hash rebuild, original source names and component-wide identity remain open.
No progress gate changes. The next comparison is the wrapper at 0x3ed33f0.

## Replay from the repository root

```sh
p=research/work-items/RE-001-node115-l1shared-low-nonce-sweep
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_nonce_sweep_115.py -v
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/nonce-sweep-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier creates two empty Cargo homes and target directories under work/.
It uses rustc 1.95.0, edition 2021, opt-level 3, ThinLTO, overflow checks and
tikv-jemallocator 0.6.0. Only the reconstructed unit tests execute. With
`--write` it saves the linked Rust symbol as body.bin and the target observation,
source hashes, raw differences and comparison as records.json. There is no
placement or rewriting. Each single-byte low-bit flip on either side is rejected,
including the eight displacement bytes. Six further controls change the
relocation type, addend or symbol. The Rust tests cover equality, zero and
maximum floors, wraparound, allocated and unallocated empty queues, multiple
holes and an unordered suffix.
