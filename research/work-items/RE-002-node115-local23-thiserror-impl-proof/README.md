# RE-002 #3929 | thiserror-impl and the node #115 RPC error converter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `2dcdda41af4ee4f4c55ef76c163a98081b025f36`. Scope is confined to
README.md, verify.py, offline.log and MANIFEST.sha256 in this packet.

## New binding

The same byte discriminant selects a message and a packed result in two
separate tables. In particular, the converter stores **4444** with
`pruned history unavailable` and **4445** with
`Block access list not available for pre-Amsterdam blocks`. Both have
low word 7. The distinction survives even though the two blocks have the
same formatter setup and output layout.

| Input tags checked | Caller block | Low u32 at output +48 | Signed i32 at +52 |
|---|---|---:|---:|
| 0, 1, 2, 9, 11, 14, 22, 23 | 0x5bdbf5a | 5 | -32602 |
| 12, 13 | 0x5bdbfcc | 6 | -32603 |
| 8, 19 | 0x5bdc034 | 7 | -32001 |
| 6 | 0x5bdc2ca | 7 | 4444 |
| 35 | 0x5bdc258 | 7 | 4445 |

The verifier reads PC-relative .eh_frame starts and ranges for the
converter, Display and writer. At 0x5bdbf30 RSI is saved in RBX and RDI
in R14. Table 0x941b08 indexes on byte [RSI]. Each checked block passes
RBX unchanged in RDI and a stack formatter in RSI through RELATIVE slot
0x64e2288. At 0x5bd7df0 the second dispatch uses [RDI] and table
0x940e64. The 14 selected arms load the writer and tail-jump via vtable
offset 24 with the literal pointer and length in RSI and EDX. The caller
supplies vtable 0x64bef98, resolving that method to 0x5bdbd40.
On AL zero the caller copies the three buffer words to output +24..+47.
The packed immediate reaches the store at 0x5bdc8ce, including the shared
load at 0x5bdc8c4 for tags 12 and 13. The log gives the call and immediate
bytes, then tag, caller block, Display arm, literal VA and size, signed
code and text. All addresses are ELF VAs.

## Source and limits

The MIT OR Apache-2.0 proc macro at
`src/node115-db/vendor/thiserror-impl-2.0.21/Cargo.toml` is a build input
of the independent RE-008-node115-foundation-eth-api-error-display probe.
Its src/expand.rs builds a match on self and src/attr.rs emits write_str
for plain literals. The probe's src/lib.rs supplies the ordered attributes.
Its names and literals came from target analysis. The independent check
here is the caller's code selection and argument flow. The earlier
RE-011-node115-new24-evm-rpc-625-proof already traced tag 2.

The verifier hashes both bodies using the foundation-eth-api-error-display
window and computes differences directly. Of 1763 bytes, 244 differ raw,
all inside the prior object's 70 four-byte relocation fields. No caller
bytes or data are masked. This replay uses the existing rebuilt.bin.
It does not rebuild the probe. The target's precise derive provider,
version, fork and build graph remain unknown. Equivalent hand-written
Display code could have the same behavior.

Interpretation assumes the observed x86-64 register convention and valid
enum tags. The high word is interpreted as an RPC code from the converter
context. Wire serialization, the other 23 tags, allocation, writer internals,
failure paths and whole-node equivalence remain outside this check.
No target execution or gate change.

## Offline replay

Run from the repository root with Python 3, pyelftools and Capstone 5
(x86-64 Intel syntax, tested with 5.0.7).

```sh
p=research/work-items/RE-002-node115-local23-thiserror-impl-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The control swaps decoded caller entries 6 and 35 in memory while
preserving Display, literals and both valid code blocks. The check rejects
tag 6's resulting code mismatch. The captured ELF remains unchanged.
