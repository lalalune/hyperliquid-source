# RE-001 #3906 · Partially moved setup result in the startup future

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation allocation for rust-core dependency code. Reference f1027c6834,
plus this lane's [setup](../RE-001-foundation-startup-join-2a98740/)
and [cycle](../RE-001-foundation-startup-cycle-2a94e10/) probes.
Static ELF virtual addresses. No progress gate.

## Evidence

How does the parent retain the setup result while awaiting the next
4 KiB future? The 0x2ac2bf0 cleanup calls 0x2ac2050 at 0x2ac2c0b.
The poll at 0x2af45f0 calls it at 0x2af5c79 and 0x2af6483 and calls
the small result helper at 0x2af63fd. All sites are decoded from
their containing FDEs in replay.py.

The parent reads +0x4e. State zero releases owners at +0x30, +0x38
and +0x40. State 3 calls 0x2a93ba0 on +0x50. State 4 checks +0x10b8
and drops 0x2a94e10 at +0xb8 for nested state 3. It frees a vector
at +0x60 with stride four and consumes the tree at +0x78 via
0x24415c0. The unwind arm calls the already registered 0x2ab9cc0
on +0x50 instead. Both paths converge on cleanup of the result at
+0x18, clearing two flags at +0x49 and releasing the remaining
owners at +0x10, +8 and +0.

The normal path compares the result word in RSI with 0x8000000000000002
at 0x2ac2181. A signed lower value skips to 0x2ac21bd. At 0x2ac2284
the unwind path makes the same test in RDI before calling 0x2ab9d60.
Thus words 0x8000000000000000 and 0x8000000000000001 bypass this
release on both paths. The standalone helper accepts two words in
RDI and RSI. For those two tags it tail-jumps to 0x2ac3a80 with
the second word. Nonnegative capacity selects the vector case, with
zero skipping deallocation and other capacities scaled by four.
Other negative tags skip both releases.

## Producer and poll evidence for four labels

Let M be 0x8000000000000000. The setup poll 0x2adce40 saves its
output pointer at stack +0x208. At 0x2add160 it forms M+3 and jumps
to 0x2add8cc to write three words and set state 1 at +0xf8a.
The path through 0x2adfcbd writes M+4 to the first word only and
sets state 3 at the same offset.

The call at 0x2af4797 passes stack +0x2f8 as output and RBX+0x90 as
the setup frame. At 0x2af47ac a first word of M+4 branches to
0x2af4dfc with AL equal to 3. I infer this is Pending. Fallthrough
copies 24 bytes to RBX+0x58 and calls the setup destructor at
0x2af47e5. These offsets agree with a parent starting at RBX+0x40.

On the path through 0x2af4897 the first saved word selects an index.
Negative signed values have the high bit cleared by XOR with M.
Nonnegative values select index 2. Two RIP-relative addresses give
the u64 lengths at 0x4588a0 and signed i32 displacements relative
to 0x606f48. The addresses and lengths below come from those tables.

| First word | Index | Address | Bytes | Label | Inferred ownership |
| --- | ---: | --- | ---: | --- | --- |
| M | 0 | 0x605905 | 15 | network upgrade | box moved |
| M+1 | 1 | 0x605914 | 5 | fresh | box moved |
| nonnegative | 2 | 0x605919 | 5 | stale | vector retained |
| M+3 | 3 | 0x60591e | 7 | missing | no release |

At 0x2add83d the producer reads a count from +0xa8. For a nonzero
count it requests four times that count from slot 0x64df480 and
copies that many bytes from the pointer at +0xa0. The call at
0x2add876 resolves to the memcpy GLOB_DAT slot 0x64df508. For zero,
0x2add87e sets R15 to 1. Both paths save the count at stack +0x1f0
and release a box via 0x2ac3a80. They converge on the same three
output words at 0x2add8cc, now count, pointer, count. This explains
how the stale case can retain a vector with capacity equal to length.

The index calculation alone would also map M+2 to 2. The destructor
would skip vector release for that word. No M+2 producer is claimed.
The replay checks both output paths, the copy, the index calculation
and all four label slices, including shifted and truncated controls.
These are selected instructions in two larger polls. Neither poll
receives a byte window.

## Implementation and comparison

The Rust model moves each of two possible boxes out of the setup
result before the second await. This explains the parent's bypass
and the helper's ability to release an intact box. The enum also
has a Vec of four-byte arrays and one empty variant. The word build
uses u32 instead. Both match the two cleanup bodies. The compiled
empty Vec pointer probe returns 1 for [u8; 4] and 4 for u32. Only
the former agrees with the producer. This supports alignment one
without identifying the original element type. The result and its Poll
wrapper both occupy 24 bytes in the probe. A Rows layout stores the
vector before a BTreeMap of u32 to unit. Two consumers keep the
dying_next helper out of line. The three moved temporaries model
flag lifetimes. Their identity is unknown. The model uses the
earlier setup function with an opaque non-unit result. The future
size is checked at 4,288 bytes during compilation.

| Complete FDE, end exclusive | Bytes | Raw equal | Stable equal | Fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2ab9d60..0x2ab9dad | 77 | 71 | 69/69 | 2 | 0 |
| 0x2ac2050..0x2ac22ec | 668 | 586 | 584/584 | 21 | 84 |

Two fresh builds agree. Neither whole body is raw equal. All masks
cover four-byte PLT32 or GOTPCREL relocations with addend -4.
offline.log lists every destination and census.json preserves the
comparison. The direct setup, cycle, box, Rows and result helper
relocations select the matching sections in the same object.
The first three helper bodies also match the earlier object hashes.
Rows reproduces all 147 stable bytes, including the same map iterator
role and free slot. These four prior placements receive no new credit. Following the external
iterator symbol to its defining codegen unit gives **850 bytes against
834 at 0x24415c0** in both builds. This is an extent mismatch. The
call role agrees, but the probe does not establish the original map
type or reproduce that helper. No alignment or credit for this edge's
callee. The separate wave20 comparison remains unchanged.

The helper has a zR CIE and no LSDA. The parent FDE at 0x117a238
uses LSDA 0x25bf74. Its object exception table matches completely.
The CIE and FDE comparisons exclude CIE reference and initial PC,
plus the parent's personality and LSDA fields. The verifier checks
the personality slot and resolved shared-owner and allocator slots.

Holding a borrow instead of moving the boxes keeps the 77-byte helper
but gives a 641-byte parent. Removing the empty variant gives 71 and
632 bytes respectively. The extra build retains the original fifth
variant as a control. It gives identical parent and helper bytes.
The four-label interpretation depends on the poll and table evidence.
All 745 single low-bit flips, 23 redirected
operands, shifts and short and long controls are rejected.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). build.sh uses
opt-level 3, checked overflow, ThinLTO with 16 final codegen units,
and a no-op linker. Fresh output directories are required.
Neither captured code nor the probe runs.

~~~sh
p=research/work-items/RE-001-foundation-startup-result-2ac2050
bash "$p/build.sh" work/result-a
bash "$p/build.sh" work/result-b
python3 "$p/replay.py" work/result-{a,b} >work/result.log
cmp "$p/offline.log" work/result.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial generation adds --write to replay.py and uses --register with
census.py followed by make catalogue. Source names and payload types
remain hypotheses. Exact map types, the transitive helper graph,
placement, vtables, the poll's live branches and full ELF identity
remain open. Next trace the sources of R14 and R15 at the other
0x2add8cc predecessors in 0x2adce40.
