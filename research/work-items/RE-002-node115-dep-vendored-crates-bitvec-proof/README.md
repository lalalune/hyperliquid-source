# RE-002 #3929 — bitvec domain selection in Linux x86-64 node #115

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet only. Probe revision `9ec2f51b628d39a246e53034d4d8615eabf02e06`.

## Finding

The six constructor bodies cannot distinguish the two candidates. The linked
panic locations can. Registry bitvec 1.0.1 reproduces all eleven constructor
location references by source suffix, line and column, plus the caller's
bounds coordinate. The checkout's 1.1.1 misses five distinct coordinates.

| Site | Target and 1.0.1 | Checkout 1.1.1 |
|---|---|---|
| domain.rs major | 416:34, 420:5 | 417:34, 421:5 |
| domain.rs partial_head | 455:5 | 456:5 |
| domain.rs partial_tail | 474:32 | 475:32 |
| slice.rs assert_in_bounds | 1585:3 | 1601:3 |

In domain.rs a single additional documentation line after line 354 explains
the shift. In slice.rs the later source adds two eight-line blocks before
the assertion. The separate set probe exercises that assertion without
claiming the complete caller is set. The remaining constructor references
agree at order.rs 153:12 and core ops/bit.rs 517:1.

## Native boundary

The vendor inventory and build provenance agree with six paths beginning
at vendor marker offset 0x43911a (first marker), no version in the directory
and twelve RELATIVE-backed location records across those paths. No
z_forks/bitvec/ marker was found in .rodata. The compiler and linker strings
match rustc 1.95.0 and LLD 22.1.2. No inferred catalogue seeds were used.

The 711-byte FDE at 0x5bdf610 has the hash recorded under
node115-w3-thinlto-vendored-crates-5bdf610. Its WarmAddresses::set_precompile_addresses
name is an existing revm-context 41.0.0 attribution. The ELF establishes the
following dispatch independently of that name. At 0x5bdf679 the element
count in rdx is tested for zero. A zero count selects empty. Otherwise
a zero head selects spanning for tail 64 and partial_tail for other tails.
With nonzero head, tail 64 selects partial_head. The remaining branch selects
minor for one element and major otherwise. The two paired selections share
cmove at 0x5bdf6d0. The indirect call at 0x5bdf6e8 passes output at rsp+24,
aligned base in rsi, count in rdx, head in ecx and tail in r8d. The caller
tests the first output word at 0x5bdf6f0 and references the bounds location
at 0x5bdf8c5. This supports a 64-bit Lsb0 interpretation. The exact Rust
type and mutability remain ambiguous.

The selector edges and all six complete body hashes are in offline.txt.
The four node115-w2-thinlto windows at 0x5bdf110, 0x5bdf1a0, 0x5bdf230 and
0x5bdf310 already carry 1.1.1 labels. The two node115-revm-raw windows at
0x5bdf210 and 0x5bdf370 are raw matches (26 and 27 bytes). Coordinator
recommendation is to retain those comparisons and qualify source attribution.
No additional registerable bytes or gate change.

## Comparison and limits

Each independent release object covers 592 bytes. There are 66 differing
bytes, all inside 22 four-byte object relocation fields. All 504 other bytes
agree. The object retains GOT displacements, so its mask differs from the
prior external-bindings comparison. Each PC32 field is checked against a
target location and an object path relocation. Build roots and path lengths
are allowed to differ. Each GOTPCREL field resolves through the target GOT
to a shift-left or subtraction helper with corresponding diagnostic text.
No constructor field is silently discarded. The verifier checks indexed
ranges against .eh_frame, complete decoding and local direct jump boundaries.
It does not establish reachability of every block, downstream panic semantics,
whole-caller equivalence, other dependencies or a unique source revision.

The MIT registry candidate is checksum-pinned in Cargo.lock. The comparison
uses the in-tree src/node115-db/vendor/bitvec-1.1.1 pinned by the probe revision,
also selected by checkpoint-hash/Cargo.toml and its lock via revm-bytecode.
That local lock includes serde. Both probes use default features, release
optimization and checked overflow, with their own locks. The local vendor
build emits warnings. These choices do not recover the private Cargo graph,
feature set, LTO policy or local edits. Another release or fork preserving
these coordinates remains possible.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools
0.32 and rustc 1.95.0. Run from the repository root with work/index
available and the locked crates cached. The verifier runs cargo +1.95.0
rustc --offline --locked --release -j2 for each manifest with temporary
target directories under work and --emit=obj. No target execution.
It flips one bit separately at minor offsets 0x11 (width immediate) and
0x45 (location displacement) in memory and requires both rejections per build.

```sh
D=research/work-items/RE-002-node115-dep-vendored-crates-bitvec-proof
make doctor
make verify
python3 "$D/verify.py" >work/bitvec-replay.txt
cmp "$D/offline.txt" work/bitvec-replay.txt
(cd "$D" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
