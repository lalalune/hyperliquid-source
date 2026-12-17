# RE-001 #3929 · Ten pretty JSON map variants

Node #115 Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 66cb3673db, empty-attribution s3 FDEs. Foundation allocation,
dependency vendored-crates. No gate change. Static analysis only.

## Evidence

The dispatcher at 0x46b9320..0x46bae39 passes a payload at +8 and tail
jumps to the following writers. Hex addresses are ELF VAs. Widths are
decimal. census.json includes FDE addresses and ends, raw differences,
compiler symbols, each relocation and each node operand destination.

| Tag | Dispatcher jump | Writer | Bytes | Literal | Inner collect_seq | Pair bytes | Value offset |
| --- | --- | --- | ---: | --- | --- | ---: | ---: |
| c | 46ba078 | 4593750 | 1044 | 7d9f97 | 463e360 | 32 | 24 |
| j | 46ba3db | 45942c0 | 1044 | 7da15b | 460fb30 | 32 | 24 |
| h | 46ba0cb | 4597620 | 1044 | 7da160 | 45fd0f0 | 32 | 24 |
| ggg | 46babc8 | 4598760 | 1044 | 7da344 | 463a0b0 | 48 | 24 |
| r | 46b9bea | 459aff0 | 1060 | 7da049 | 462f490 | 33 | 32 |
| u | 46ba5a5 | 45958c0 | 1085 | 7d9f98 | 463a930 | 48 | 24 |
| n | 46b9fc0 | 4597a40 | 1085 | 7da15a | 45facc0 | 32 | 24 |
| iii | 46b96db | 459b420 | 1085 | 7da34a | 4608130 | 48 | 24 |
| xx | 46b986d | 459bbd0 | 1085 | 7da306 | 461cab0 | 16 | 8 |
| s | 46ba1aa | 4597e80 | 1144 | 7d9f8c | 463f2c0 | 21 | 20 |

The first five writers load the tag at +252. Four take a pointer from
the caller and load a constant length at +258. For s the caller also
supplies the length (edx = 1). The tag paths converge on the escaped
string writer 0x46708b0. Each payload builds an iterator over a tree or
deque before calling the indicated registered serializer. Paired LEAs
in its deque arm give the stride and the offset within each row. These
support a nested L1Map interpretation. The byte arrays in the probe are
layout witnesses. Their serialization and original field types remain
open, as do the event names behind these wire keys.

## Implementation and comparison

This adapts the MIT RE-001-node115-pretty-variant-tags census and the
RE-002-node115-trading-state-encoders map iterator. In a private build
directory only, the probe appends add.rs to serde_json 1.0.154 ser.rs and
requests inline(always) on serialize_str, serialize_newtype_variant and
format_escaped_str. The fixed-size wrapper assumes valid UTF-8. Only
the wrapper addresses are taken. The original source organization and
inlining decisions are unknown. A single enum iterator produced extra
stores on the tree path. Delegating through the outer Iter with a separate
tree step reproduced all ten full bodies.

Two clean builds produced identical records. Eight distinct unlinked
bodies cover ten separate FDEs. Raw agreement is 10,040/10,720 bytes,
zero raw-equal functions. All 10,020 bytes outside the 175 compiler
PC32, PLT32 and GOTPCREL fields agree. Each field is four bytes with
addend -4. The verifier checks the memcpy slot, reserve calls,
escaped-string and map calls, literal data, panic slots and serde_json
Locations (ser.rs 2022 and 2032, column 9). No linked bytes are inserted.
The unwind comparator returned equal on all ten compiled and target
records including the CFA programs. None has an LSDA.

Flipping an entry bit fails comparison. Flipping the first relocation
survives the mask but fails destination comparison. Shortening the
unwind range by one fails its check. The Rust test compares empty,
tree and deque representations at u8 endpoints. It is only a probe
control. No captured ELF is executed.

## Reproduce

Run from the repository root with Python 3, Capstone, pyelftools and
rustc 1.95.0. The script uses the locked offline vendor set and the
RE-002-node115-json-pair-collect allocator ABI. It builds for
x86_64-unknown-linux-gnu with ThinLTO, opt-level 3, overflow checks,
16 codegen units, path remapping and saved compiler objects.

```sh
d=research/work-items/RE-001-node115-pretty-map-tags
python3 "$d/census.py"
python3 "$d/register.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4593750 --stop-address=0x4593b64 artifacts/node/115/hl-node
```

Initial capture used census.py --write, register.py --register and
make catalogue. Helper identity beyond the checked edges, link placement,
full data and vtable closure and the integrated build remain unresolved.
Next trace the value serializer of each 24-byte-key row to distinguish
the three 32-byte instances sharing the same unlinked writer.
