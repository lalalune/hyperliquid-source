# RE-008 #3926 — What does the mempool rejection collector release on unwind?

Consensus, Rust core dependencies. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 176dfdc5d1. This packet measures two complete drop functions
identified via callers in the [inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv).
All ranges below are half-open ELF virtual addresses.

## Reproduce

From the checkout root on Linux x86-64 with rustc 1.95.0 (LLVM 22.1.2),
Python 3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-008-node115-mempool-rejected-drops
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" >work/rejected-drops.log
cmp "$p/offline.log" work/rejected-drops.log
python3 tools/byte_window_overlaps.py
```

The script writes objects under work/ and reads the node as data. The optional
`--write` flag regenerates bodies.bin and census.json. No Cargo graph, link step
or captured executable is required for the compile. The digest check and
comparisons require artifacts/node/115/hl-node.

## Observations

See [multistep trace, observation 39](../RE-008-node115-consensus-multistep-trace/README.md)
and [retention](../RE-008-node115-mempool-prune/README.md). The outer FDE
[0x2e1f9b0,0x2e1fe27) calls 0x23669d0 at 0x2e1fac7 and 0x2e210f0 at
0x2e1fdca. The collector [0x23669d0,0x2366e17) calls 0x2dd4310 at
0x2366a69 and 0x2366c8d. Its cleanup blocks starting at 0x2366dd2 pass
rsp+0x20 to 0x22fa420 at 0x2366dda and rsp to 0x22fe9a0 at 0x2366de2.
Paths at 0x2366df7 and 0x2366e0a call just the row or vector drop before
resuming unwind through 0x63f0a50. offline.log includes these edges, the
outer tag handling and full disassembly for both drops. All four FDEs
decode through their exact ends.

| FDE | Body | Instructions | Raw equal | Fixed equal | Placed equal |
| --- | --- | ---: | ---: | ---: | ---: |
| 0xcfc2e8 | [0x22fa420,0x22fa47e) | 31 | 86/94 | 86/86 | 94/94 |
| 0xcfcb34 | [0x22fe9a0,0x22fea58) | 62 | 176/184 | 176/176 | 184/184 |

The row drop branches on byte +32. For tag 16 it tests capacities at +40
and +64 independently and frees the pointers at +48 and +72 respectively
when capacity is nonzero. Tags 19 and 32 take only the first path. Other
tags return directly. The vector walks 104-byte rows, inlines the same
logic and releases the allocation for capacity times 104 bytes when nonzero.

## Implementation and comparison

drops.rs uses a 32-byte key and 72-byte reason layout adapted from
[admission](../RE-008-node115-mempool-admission/admit.rs) and includes
the [allocator model](../RE-008-node115-rpc-constructor/alloc.rs).
String models an owned byte buffer. UTF-8, original variant names, exact
variant count and payloads with no drop work cannot be inferred here.

Two edition 2021 object builds at O3, CGU 1, PIE and checked overflow give
identical function bodies, relocations and frame evidence. bodies.bin holds
the two unmodified STT_FUNC sections in table order. census.json records
their hashes, offsets, FDEs and placement fields. The only excluded bytes
in the fixed column are four 4-byte R_X86_64_GOTPCREL fields with addend
-4 at row +0x2c/+0x47 and vector +0x20/+0xaa. Each instruction addresses
slot 0x64df4a0, whose RELATIVE relocation points to 0x635de30. Resolving
each operand as slot minus field VA minus four reproduces every byte.
The model calls _rjem_sdallocx. This checks the endpoint only. Neither
extent has an internal dynamic relocation, vtable call or LSDA. The shared
listener certificate frame check compares unwind programs allowing placement
and trailing DW_CFA_nop padding.

Changing tag 19 to 20 changes byte 12 of the row and 69 of the vector.
Giving tag 16 one buffer shortens the bodies to 41 and 141 bytes. The
comparison rejects one-byte truncation and extension and a low-bit flip at
each of 278 positions, including all operand bytes.

## Remaining scope

No gate requested. The two core dependencies count once. The allocator,
collector, outer routine, and classification logic are outside this comparison.
Next determine how 0x2dd4310 chooses which rows enter the vector.
