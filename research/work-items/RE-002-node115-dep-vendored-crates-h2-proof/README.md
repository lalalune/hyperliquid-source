# RE-002 #3929 | h2 HPACK caller and table bindings on node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates / h2. First successful full comparison on
`2973fb5647009ec74c3ae5219c0a7535e87a8f9d`. Static offline analysis only.

## Observations

The ELF reproduces the 33 distinct h2 source files in
RE-002-node115-vendor-inventory and the 279 occurrences beginning at file
offset 0x43062c in RE-002-build-provenance. Neither supplies a version.
There are zero literal z_forks/h2/ hits.

The direct calls below agree with the transport-hpack-decode-115 and
transport-hpack-encode-115 packets. The new comparison follows these edges
through the actual PC-relative operands to independently compiled constants.

| Caller FDE start | Call site | Callee FDE | Table VA | References | Raw equal bytes |
|---|---|---|---|---:|---:|
| 0x177be90 | 0x177c16c | 0x179d5b0..0x179d75a | 0x4884a0 | 3 | 65,536 |
| 0x17acf90 | 0x17acfd1 | 0x179d760..0x179d8fc | 0x487490 | 2 | 4,112 |

The comparison includes padding and the final encode entry. No table bytes
were masked. Starting from the empty prefix, the verifier reconstructs the
mapping from the target's 256 state numbers to proper prefixes of its 257
codes. It consumes each possible four-bit input at each state and checks the
next prefix, emitted octet, EOS rejection and final-state acceptance (empty
or up to seven one bits). Of 4,096 edges, 3,840 emit and 15 reject EOS.
On rejection the remaining fields are ignored. Flipping bit zero in the
target copy at 0x4885a8 fails the octet check independently of the digest.

The retained RE-002-node115-thinlto-external-slots-link compiler bodies
agree at 758/838 bytes. All 80 differing bytes occupy 20 four-byte operands.
Five PC32 references reach the tables, eight PC32 references reach source
locations and seven GOTPCREL references reach four helper entries through
R_X86_64_RELATIVE. The log also identifies eight already equal displacements.
The h2 locations select the shift and subtraction on line 50 and decoder
lookup on line 79. The bytes locations select lines 593, 1119 and 1191.
The replay checks actual FDE start and range fields against the index and
walks direct branches from each entry, assuming calls return and excluding
exception edges. Reachability is structural and can include panic fallthrough.

## Inferences and limits

The codebook, state numbering, layout and source coordinates support the
published h2 0.3.26 Huffman implementation in the native string paths.
Catalogue labels suggest bytes reserve_inner, put_slice and split_to at
0x161d1f0, 0x161da20 and 0x161d6b0. Helper semantics, symbol uniqueness and
private callers above these string routines remain open. The address at
0x161dc50 is left unnamed. No private table change was observed. Local edits
elsewhere, 0.3.27 or other compatible releases remain possible.

The fresh probe compiles the unmodified Huffman module and its error enums
with bytes std, rustc 1.95.0 -O and overflow checks, without ThinLTO. Its
decode/encode sections are 422/278 bytes versus 426/412 in the target.
These are failed code matches. Exact Cargo graph, features, compiler flags
and whole-crate identity remain unresolved. All four text windows already
exist in the catalogue. No new text candidates or gate changes.

## Evidence

Run from repository root with the indexed target, Python 3.12.3, Capstone
5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e). The two MIT inputs
h2-0.3.26.crate and bytes-1.11.1.crate must be in the default Cargo registry
cache. The verifier checks the archive hashes recorded in offline.log,
extracts under work/ and invokes rustc sequentially. No node execution.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-h2-proof
python3 -B "$p/verify.py" > work/h2-replay.log
cmp "$p/offline.log" work/h2-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
