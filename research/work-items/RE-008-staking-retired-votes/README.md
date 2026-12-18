# RE-008 #3928 · Follow retired signers and the jail vote map from CStaking

Linux x86-64 node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static staking evidence based on 0182ec51d2 and the sibling
RE-008-staking-delegation-json build of the locked MIT harness at
1a3e8927f730fedbf665a865d68d041d5cdce9a8. Addresses are ELF VAs.
The evidence covers two complete FDEs and direct paths to them.

## Evidence

| FDE (end exclusive) | Owner | Raw equal | PC32 / PLT32 / GOTPCREL | Equal outside relocations |
|---|---|---:|---:|---:|
| 0x2c7ade0..0x2c7b0a3 | staking | 635/707 | 6 / 8 / 4 | 635/635 |
| 0x25408c0..0x2540be0 | vendored-crates | 737/800 | 4 / 10 / 2 | 736/736 |

From the CStaking writer, 0x2c7a1ea calls 0x2ce5880. Its lea at
0x2ce5888 points at retired_signers (0x60cc00). The tail jump at
0x2ce5894 reaches 0x25a22e0. Calls at 0x25a23e8 and 0x257376d lead
through 0x2573380 to the 707-byte value writer. The latter writes
validator (0x60eab4), using rbx+8 at 0x2c7ae52, sizes 42 and 20,
and the hex formatter at 0x2630fd0. It writes last_epoch_round
(0x454310) second and passes the record base at 0x2c7aeca. The
callee loads a word from this pointer at 0x25b0f59. These observations
support RetiredSigner with the validator at +8 and round at +0.
The existing Round wrapper gives a 770-byte writer here. Changing
only this field to u64 in the candidate yields the comparison above.
This does not determine the original Rust type. In particular the
entry helper at 0x25b0f10 is 251 bytes against 258 compiled.

The other path starts at 0x2c7a176 through 0x2ce5610 (jvt) and
0x28a6760. It reaches the ValueState writer 0x289d710, whose hvs key
is at 0x5ff719. From 0x289d7a4 the call to 0x25aeec0 leads through
0x25aefcb to the 800-byte sequence collector. The collector compares
the iterator tag with 2 at 0x25408fc and calls 0x238a560 at
0x2540a2f and 0x2540a5e. Literals at 0x5f2604, 0x5f21c8 and
0x5f1452 are newline, comma-newline and opening bracket. Its last
instruction is ud2 immediately before the next FDE. The harness
models the second voter type as the uninhabited NoVoter. That
explains a collector without a successful element writer in this
build. The comparison cannot establish the exact source type or
runtime map contents. This shared serde_json collector goes solely
to the foundation dependency shard.

## Reproduce

Run from the repository root, Linux x86-64, rustc 1.95.0, pyelftools
0.33 and Capstone 5.0.7. The build uses offline locked Cargo, ThinLTO,
optimization level 3, overflow checks and saved objects. No captured
artifact or generated writer is executed.

```sh
p=research/work-items/RE-008-staking-retired-votes
d=$(mktemp -d work/retired-votes-XXXXXXXX)
for n in first second control; do bash "$p/build.sh" "$d/$n" "$n"; done
python3 -B "$p/census.py" "$d/first" "$d/second" "$d/control" >"$d/check.log"
cmp "$p/offline.log" "$d/check.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2c7ade0 --stop-address=0x2c7b0a3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x25408c0 --stop-address=0x2540be0 artifacts/node/115/hl-node
```

Use --write on the census to regenerate bodies.bin and census.json.
Register with `python3 -B "$p/register.py"` followed by `make catalogue`.

## Comparison and limits

Each path starts at the compiled CStaking symbol. For every hop, the
parent's full body must match outside the object's four-byte relocation
fields, each with addend -4. The call or tail jump in the original must
point at the successor and its PLT32 operand in the object must reference
the next compiled function. census.json records these edges, offsets,
hashes and symbols. No parent counts again. bodies.bin concatenates the
two unmodified object bodies in table order. Independent builds must
agree on those bytes and all records. Each leaf rejects truncation,
both one-byte shifts, dropping any individual mask and flipping the
low bit of each unmasked byte. The Round control preserves the hvs
body and masks. Both CFI streams (63 bytes each) and the shared
24-byte zR CIE match. Neither leaf has an LSDA.

All direct helper bodies of the two leaves agree outside their own
relocations except the integer entry above and the iterator at
0x238a560 (316 bytes versus a five-byte jump to a 178-byte body).
The memcpy slot has a dynamic symbol check. Panic locations compare
file suffixes and line/column only. Transitive data and calls, vtables,
dynamic implementations, complete unwind placement and the component
denominator remain open. No gate change. Next compare the 251-byte
round helper from the tracker build against this specialization.
