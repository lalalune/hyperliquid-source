# RE-001 #3925 · Subaccount reverse lookups

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [previous comparison](../../../RE-007-node115-risk-exchange-vaults-logic-byte-matches/)
supplied the lookup bodies with stand-ins for the calls. Can a real map
supply the bodies **and** the objects referenced at all six fields?

| #115 start | Bytes | Rust operation | Relocations in the body |
|---|---:|---|---|
| 0x366af60 | 213 | copy the master for a subaccount | +107 hash, +121 index, +194 bounds location, +209 bounds panic |
| 0x366b040 | 134 | test membership in the same reverse map | +101 hash, +115 index |

The [table](operands.tsv) compares every field. The two calls to
0x4717440 agree through its +117 call to 0x45927a0, including all 471
bytes of the shared writer. The two calls to 0x3ed25b0 reach the same
290-byte index lookup. Its source locations and the bounds location
at 0x6493b30 differ only by path under the existing audit rule.
The latter has line 762 and column 26. The GOT field resolves to
0x1680cbf. All other body bytes are compared by the audit's truncated
SHA-256 after masking compiler relocations. See [compiled.json](compiled.json)
for the per-body masks, lengths, digests and nested operands. This adds
no bytes to the existing placed-body count.

## Interpretation and controls

The probe uses a 20-byte key with one byte-slice write and an IndexMap
reverse index at offset 72. The first map supplies the preceding layout.
Its value type is illustrative. The probe does not establish that type,
the original dependency version, any write operation or a unique Rust
declaration. The index helper's historical label mentions 2.7.1. Our
vendored 2.10.0 build matches the bounds location. Keeping hashbrown
0.15.4 instead of 0.15.2 leaves differing source locations in the
index helper. Neither library source was modified.

The registration and prehashed lookup functions keep real map operations
available to the optimizer. The separate 16-byte input exercises the
[second width observed in #115](../../../RE-002-node115-local23-siphasher-proof/).
Taking the address of DefaultHasher::write instead produces the same
471-byte length with 0xfb at +35 where #115 has 0xf8. The Python test
reintroduces this change and checks that both hash calls lose credit
while the other four fields retain it. The audit rejects four callee
mutations and a changed source line. The Rust test checks a forward-only
entry, two distinct reverse keys and twenty one-byte misses.

## Repeat from the repository root

Use the tracked vendor directories and rustc 1.95.0. Two clean target
directories yielded the same graph in [offline.log](offline.log).
As for the other records, the capture preserves lengths and replaces
the checkout prefix with underscores. A different source path can affect
the saved graph, including Rust symbol hashes. Compare the resulting
operands and bodies in that case.

```sh
p=research/work-items/RE-001-node115-vaults-operand-content
t=$p/records/tracker
mkdir -p work
export CARGO_TARGET_DIR="$PWD/work/tracker-115"
cargo +1.95.0 rustc --locked --offline --release --manifest-path "$t/Cargo.toml" -- --emit=obj
python3 -B "$p/records/capture.py" --tracker "$CARGO_TARGET_DIR"/release/deps/tracker-*.o work/tracker-graph
cmp "$t/compiled.json" work/tracker-graph/compiled.json
cargo +1.95.0 test --locked --offline --release --manifest-path "$t/Cargo.toml"
python3 -B "$p/current.py"
python3 tools/run_tests.py --only tests/test_vaults_operand_content_115.py
```
