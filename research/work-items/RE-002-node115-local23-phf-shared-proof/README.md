# RE-002 #3929 · phf_shared and the node #115 opcode consumer

Component vendored-crates, EVM. Base revision
`09bf261800fdc7f994a4165cc7a2968f48cd5aab`. Linux x86-64
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. All addresses are ELF VAs.

## Finding

The 154 names accepted by the vendored parser map to exactly the 154
non-fallback indices in each of five numeric dispatch tables. The generated
PHF slot itself selects a different handler for 152 of 154 names in every
table. EXCHANGE is especially diagnostic. Its PHF slot 79 (0x4f) always
selects the AL=0x26 fallback. Its value 0xe8 selects three distinct functions
across five tables. Their cold branches independently resolve to the same
source position and subtraction-overflow helper.

The table starts and driver are prior leads from
`RE-011-node115-opcode-tables` and `RE-011-node115-dispatch-static-gas`.
`RE-011-stack-control-flow-115` describes the initial stack family. The
additional evidence here is the generated lookup comparison and the
cross-family binding of the EXCHANGE relocation fields through the helper.

## Source test and limits

Under `src/node115-db/vendor`, MIT `phf_shared-0.13.1/Cargo.toml` identifies
the independent input. In `revm-bytecode-41.0.0/src/opcode.rs` the parse
feature generates NAME_TO_OPCODE from the same declarations as OPCODE_INFO.
`opcode/parse.rs` uses Map::get. For these unconditional strings,
`phf_macros-0.13.1/src/lib.rs` delegates to generate_hash and orders entries
by state.map. The independent probe follows that route directly with string
keys and u8 values. It checks phf_shared::hash and get_index against all
generated slots and phf::Map::get against all values, including a lowercase
miss. It does not compile the procedural macro or reconstruct a Cargo graph.

The probe uses the vendored fastrand 2.5.0 and siphasher 1.0.4. The packaged
revm-bytecode lock lists 2.3.0 and 1.0.2 respectively. The enclosing
node115-db lock does not list phf_shared. These are comparison inputs only.
A full-file scan found zero literal hits for the little-endian key
0xe207de9eb6020399, the 31 contiguous little-endian displacement pairs
or PUSH32. This excludes that intact representation. Dead stripping,
different generation and other consumers remain possible. The target's
parse feature, crate version and even linkage of phf_shared remain unknown.

## Static checks

At 0x29a1535 RSI takes 0x6441f00, RDI takes rsp+0xb10 and EDX takes
0x800 before the memcpy import. At 0x29a3390 the byte from the cursor
at rbp+0x118 indexes [rbx+8*opcode] and [rbx+0x800+2*opcode]. The
non-borrow path calls RAX. The prior driver analysis supplies the
intervening copy lineage. This replay checks the two sites separately.

For each table the verifier reads all 256 R_X86_64_RELATIVE addends.
102 holes share a three-byte fallback, distinct from INVALID at 0xfe
(AL=0x29). The other 154 pointers are unique within each table. Membership
alone cannot verify every handler's semantics. For DUPN, SWAPN and EXCHANGE
the verifier follows all 15 relocations to nine distinct .eh_frame starts
using the zR CIE at 0xca6ed8. It checks the +0x1a9 guard and byte read
through +0x118. The 114-byte DUPN and 120-byte SWAPN copies match exactly.

| EXCHANGE start | FDE | Location |
|---|---|---|
| 0x2997120 | 0xd73f64 | 0x6443850 |
| 0x4333570 | 0xe9cc60 | 0x6486ab0 |
| 0x50b5f00 | 0xf4f058 | 0x64a0e38 |

Each 190-byte body has a JBE at +76 to +176. Only offsets 180–183 and
186–189 differ from the first copy. The LEA passes a Location in RDI.
All three records relocate to the same 80-byte path at 0x43094e ending
in revm-interpreter/src/instructions/stack.rs, line 100 column 51.
The indirect call through 0x64df848 resolves to 0x1681e40. Its full
25-byte FDE matches the prior placed core helper in
`dep-rust-core-01.json` with both hashes checked independently and no
mask. The helper references the subtraction-overflow message and calls
through a slot resolving to 0x1680e80. No reachability claim for this
cold edge or further helper closure.

## Offline replay

From repository root with work/ present, Python 3.12, pyelftools 0.33
and native rustc (tested on macOS arm64 with 1.95.0 and 1.100.0).
Only the independently compiled probe runs. Temporary rlibs and executable
stay under work/. No target execution or network access.

```sh
P=research/work-items/RE-002-node115-local23-phf-shared-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Increasing bucket zero's second displacement by one changes seven slots.
Swapping DUPN and SWAPN addends in memory passes membership but fails
both body comparisons in each table. Raw hashes, offsets, permutation
and addresses are in offline.log. No gate or new byte credit requested.
The remaining question is whether any retained string lookup independently
binds the shared hash and displacement operations in #115.
