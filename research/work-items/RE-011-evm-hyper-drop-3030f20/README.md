# RE-011 #3918 · HyperEvm cleanup and internal block contents

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 83a9fcf1d4. EVM allocation, rust-core drop glue and vendored serde_core.
Static research, no milestone or whole-component claim.

## Evidence

The HyperEvm decoder at ELF VA 0x33b8530 calls 0x3030f20 at
0x33bc01d and 0x33bc146. The latter function drops the map at +0xb38,
dispatches through the byte-buffer vtable at 0x3030f70, calls
0x3016d70 on +0x330 and 0x302b550 on +0x388 and +0x738. The last
two offsets are 944 bytes apart. The same pair of calls occurs on
unwind. The separate sequence reader at 0x2fc0e20 calls 0x302b550
at 0x2fc14f7, 0x2fc1504, 0x2fc1c9e and 0x2fc1cc8.

In the context destructor, +0x378 selects the mempool map path.
0x302b5b8 calls the ring drop at 0x458eff0 and 0x302b5f6 calls
the tree iterator drop at 0x393f740. The optional latest block
test at 0x302b5fb compares against 2. Both the tail jump at
0x302b630 and the unwind call at 0x302b642 reach 0x3016d70.
At 0x3016d96 the next element advances by 0x150. The call at
0x3016da0 reaches 0x3d85960, the signed transaction drop from
RE-011-evm-context-seq-2fae280. The ommer loop advances by 0x300.

The call at 0x2fc0f6e in the HyperEvm sequence visitor reads its
second field via 0x3b6b4e0. Empty input produces tag 2, while a
length counter of u64::MAX branches to the overflow call at
0x3b6b66f. On a byte the cursor and counter advance once. The wire
decoder at 0x43f9100 returns tag 2 on error. On success 0x3b6b576
calls through GOT 0x64e25a8 to 0x41d5d90. A conversion failure
copies a 112-byte error for 0x30461f0. Either error becomes tag 3.
The block success path copies 0x378 bytes.

## Implementation and comparison

The earlier harness kept BlockBodyWire inside EvmBlock. In the
SendToEvmData profile the context drop already matched, but its body
child produced 350, 366 or 371 bytes across codegen units against 446.
The external HyperEvm drop was 995 bytes against 859. Here body.rs
lifts the wire transaction vector into the internal signed envelope
using the existing partial conversion. The probe keeps the C-layout
time/transaction pair and its tree walk and omits the separate U256
map walk. All three matching definitions now occur together in the
codegen unit defining the external HyperEvm destructor. The direct derivation of
EvmBlock produced a 177-byte next_element_seed. Explicitly inlining
its and_then/try_into adapter yields the matching 405-byte reader.
An exploratory variant using ? instead of and_then emitted an extra
0x340-byte copy and a 492-byte function. The harness models the
conversion error layout and leaves transaction hashes unset. Full
HyperEvm decoding, conversion and clock semantics remain unproved.

| Full FDE range | Role | Raw | Outside RELA | CFI / LSDA bytes |
|---|---|---|---|---|
| 0x3b6b4e0..0x3b6b675 | EvmBlock sequence element | 378/405 | 377/377 | 43 / 0 |
| 0x3030f20..0x303127b | HyperEvm | 755/859 | 747/747 | 67 / 104 |
| 0x302b550..0x302b68c | BuildBlockContext | 279/316 | 276/276 | 51 / 52 |
| 0x3016d70..0x3016f2e | BlockBody control | 397/446 | 394/394 | 83 / 48 |

The fourth row already has window node115-dcopy-3016d70. Its registered
label left the callee substitution unresolved. The internal BlockBody
model reproduces both signed transaction edges, at field offsets 0x31
and 0x161, as well as the header cleanup. This supports the type
inference without establishing uniqueness. Only the first three rows
are new, **1,412/1,580 raw and 1,400/1,400 outside 45 fields**.
Other codegen copies receive no credit.

bodies.bin holds full untouched post-ThinLTO STT_FUNCs. census.json
records raw differences, four-byte PC32, PLT32 and GOTPCREL fields with addend
-4, individual symbol destinations, GOT and PLT checks and unwind
bytes. The four comparisons use 58 fields in total. CFI and LSDA
agree after checking the references separately. The verifier resolves
each direct child and checks its body outside its own relocations.
The reader also checks the memcpy import, the vendored Serde Location
at 0x6473f88 and the overflow GOT entry. The candidate wire decoder
matches outside relocations. The conversion measures 873 bytes
against 828 and custom error handling measures 231 against 218.
The cleanup paths retain three negative helper results. The 849-byte candidates for
0x3936850 and 0x392d9f0 each differ in 14 unmasked bytes. The
938-byte dying_next at 0x3905690 differs in 769. Nested calls,
runtime Bytes table selection, CIE and final link placement stay
open. Next isolate the two tree code generation differences and
the remaining frame difference in 0x2fc0e20.

## Replay

From repository root, Linux x86-64 with rustc 1.95.0, cached locked
crates and pyelftools. Only independently built objects are compared.
offline.log records both clean runs from the staging directory
work/iter25/dual. Initial extraction added --write to census.py.

```sh
p=research/work-items/RE-011-evm-hyper-drop-3030f20
out=$(mktemp -d work/hyper-drop.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass/target/release/deps"
    python3 -B "$p/negative.py" "$out/$pass/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Each pass rejects truncation, opcode corruption, a shifted start,
each omitted mask and 109 in-memory mutations covering edges, helper
entries, both boundaries, PLT, FDE ranges and LSDAs. Registration used
`python3 -B "$p/register.py"` followed by staging and `make catalogue`.
