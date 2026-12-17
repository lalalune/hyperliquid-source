# RE-002 #3929 · alloy-eip2930 in Linux AMD64 node #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question — which native code consumes the vendored access-list type, and does
the repository's public candidate reproduce the embedded coordinates?

## Observations

RE-002-node115-vendor-inventory lists one file and no version.
RE-002-build-provenance/provenance-115.json records the z_vendor prefix
at file offset 0x44e2b3 inside the full path at 0x44e296. The ELF has eight
R_X86_64_RELATIVE addends pointing there. The four pairs of 24-byte records
hold string length 62 and positions 15:68 and 15:54. offline.log gives
FDE start, LEA, record, path, line, column, indirect call slot and incoming
direct jump sites. The verifier reads PC-relative start and range from the
actual indexed .eh_frame entries and decodes each selected body.

| Transaction path in length body | Shares 15:68 | Length body | Paired 15:54 |
|---|---|---|---|
| eip7702 | 0x1428460 | 0x1428d10 | 0x1429e20 |
| eip4844 | 0x142aee0 | 0x142b800 | 0x142c9b0 |
| eip1559 | 0x142d420 | 0x142dc20 | 0x142e900 |
| eip2930 | 0x142faa0 | 0x14301f0 | 0x1430990 |

Each middle body independently references the named consensus transaction
file. The outer columns are grouped by shared or consecutive records.
Association with the same transaction is inferred for those columns.
The eight column-68 sites call through 0x64df520 to 0x1681da0 (addition
overflow). Four column-54 sites use 0x64df848 to 0x1681e40 (subtraction
overflow). These descriptions follow the helpers' actual message pointers.

The catalogue already counts the four length bodies under w3 ThinLTO.
For 0x14301f0 it reports 688/704 raw equal bytes. The four differing
disp32 fields at offsets 655, 668, 681, 694 select, in order, consensus
eip2930.rs 84:9, the item record, and alloy-rlp encode.rs 409:9 and 354:5.
This resolves target-side meanings only. The other four column-68 bodies
are leads for future encoder builds, with no new registration proposed.

## Source replay and limits

The MIT source under src/node115-db/vendor/alloy-eip2930-0.2.4 reports
VCS a056a0302cfaea6f3e8c198c70c2cf91ab6f8d18. The probe uses the local
patch table from RE-002-node115-deps-wave-alloy-serde, its own locked
graph (primitives 1.7.3, RLP and derive 0.3.17), release overflow checks
and rustc 1.95.0. Only the probe runs. Seven list shapes check actual
encoded sizes against length. AccessListItem derives RlpDecodable and
RlpEncodable at 19:54 and 19:68. The compiled item overflow relocation
confirms 19:68. The two RLP exits also differ (443 and 388 versus 409
and 354). Thus the public build fails exact source-coordinate replay.
A different release or local edit remains possible. No private fork,
target lockfile, compiler flags or exact version can be established here.

At 0x1430372 the transaction supplies count at +0x78 and pointer at
+0x70. The loop reads key count at item +16 and advances 48 bytes.
The zero-key path starts at 22 payload bytes. Nonempty items use 33 bytes
per key and test the 56-byte RLP header threshold. Comparing
[0x14303a0,0x1430467) to probe list_length [0x40,0x107) finds 58 of
199 bytes different but all 51 decoded instructions agree under the
explicit register map and relative branch offsets with three named
overflow exits. The stride mutation fails this comparison. This supports
inlined access-list length semantics. Entry setup, empty outer list,
exit bodies, further panic dispatch and whole-function equivalence are
outside that comparison. No additional byte or gate credit.

## Evidence

Change types: non-ui

Test results: Linux AMD64, packet prepared on 8d937f7e7fdb51b859b17a612e625be1f04f3457.
Run from root with the node-115 FDE index present.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-eip2930-proof
{ bash "$p/build.sh" 2>work/eipbuild.log; python3 "$p/verify.py"; } >work/eip-replay.log
diff -u "$p/offline.log" work/eip-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: offline.log records the native references, two helper
bindings, source mismatch, compiled loop comparison and corrupt control.
