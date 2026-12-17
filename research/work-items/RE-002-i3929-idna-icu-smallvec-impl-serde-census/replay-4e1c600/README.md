# RE-002 #3929 · Replay of impl-serde serialize_uint

On 2974bcce7ce69f63ca50ae3ec35927bdc89f8dd5 the live census stops at ELF VA
0x4e1c600 (see before.log). The registry retained the RE-002 dependency
window and RE-010 prior candidate. RE-012's independent comparison is
still scanned as another placement. It has no ID in records.json and
is neither target-only disassembly nor the named RE-010 prior candidate.
The existing exceptions therefore cannot replay this comparison.

## Ownership and target proof

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The RE-012 branch at 224d1a3020521d27d75dfd5ea79575ed3e97e55c registered
`node115-dep-nv-json-4e1c600`. RE-002 at a95d9069e39221fd996de17e5598683f9dc7a9c6
reclassified five RE-010 copies. The reconciliation at
ec8efcfac93f005141d8b7a569e415bf6695d85f retained
`node115-i8595-is-4e1c600` in deps-wave-3929.json. The live registry has
one overlapping owner. The older RE-012 registration table describes
its branch. Its archive remains pinned for other comparisons.

[Static results](static.log) cover the .text FDE [0x4e1c600,0x4e1c74a),
file offset 0x4e1b600. At 0x508a5fa the NV signature integer writer
calls this copy with lengths 66 and 32. Its zero literal is at 0x918566,
the impl-serde Location at 0x649cfc8 and the to_hex_raw slot at 0x64e4d08.
RE-002 record 24, RE-012 record 5 and RE-010 record 1509 have identical
330-byte source slices at offsets 0, 2399 and 128091 respectively.
The equal RE-010 stand-in alone cannot establish provenance. The two
dependency records agree on all nine four-byte relocations (PC32,
PLT32 and GOTPCREL, addend −4). 299 bytes agree raw, all 294 outside
the operands agree, and applying RE-012's destinations reproduces 330.

## Replay

The second base check and patched tests used
6143ad0801d9b8302fe0c18790eb0a8616a9711e. From the repository root run

```sh
p=research/work-items/RE-002-i3929-idna-icu-smallvec-impl-serde-census
base=6143ad0801d9b8302fe0c18790eb0a8616a9711e
git show "$base:$p/census.py" | python3 -c 'import sys; __file__=sys.argv.pop(); exec(compile(sys.stdin.read(),"<base>","exec"))' --verify "$p/census.py"
python3 "$p/census.py" --verify
python3 tests/test_audit_i8595_idna_icu_smallvec_impl_serde_census_115.py -v
sha256sum artifacts/node/115/hl-node
grep '^0x4e1c600' work/index/node-115-fde.tsv
objdump -d -Mintel --start-address=0x508a5ed --stop-address=0x508a5ff artifacts/node/115/hl-node
CARGO_TARGET_DIR=work/re3929/target RUSTFLAGS="-C save-temps" cargo +stable build --release --locked --offline --target x86_64-unknown-linux-gnu --manifest-path "$p/harness/Cargo.toml"
```

[Before](before.log) and [after](after.log) include the focused suite
and standalone replay. The exception requires the reviewed RE-012
export, its pinned archive slice, the pinned census and its sole
matching registry owner. A changed export requires review even if
repinned. The new test also rejects a moved copy, a changed source
byte, missing pins and competing owners. RE-010 checks remain separate.

Cargo and rustc 1.97.1 were available. Offline resolution stopped at
chrono (101). These results use the committed 1.95.0 comparison inputs.
A fresh pinned rebuild and transitive helper identity remain open.
No new byte credit, first-party attribution or gate change.
