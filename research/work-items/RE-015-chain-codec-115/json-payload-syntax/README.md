# RE-015 #3909 Global configuration • malformed object payloads

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base c324f30f44201e7b4f41944f8d356c2606cddfea.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0

```sh
q=research/work-items/RE-015-chain-codec-115/json-payload-syntax
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

offline.log retains locked offline checks, two optimized builds, input hashes,
complete disassembly of six FDEs in ELF VA coordinates, table bytes and
comparison counts. Only reconstructed code runs. The script uses the sibling
json-unit-object probe and json-quoted-value image and position helpers.

## Evidence and comparison

At 0x1e3e831 and 0x3fd27c1 non-n bytes after whitespace reach
[0x1d76fd0,0x1d772d7) and [0x3ef2ab0,0x3ef2db7).
Signed tables at 0x5cf158 and 0x7beb94 route f and t to comparisons
that store the next cursor before testing each continuation. Truncation
selects 5 and mismatch selects 9 via current position. Invalid leaders
select 10 via peek without consumption. The correction wrappers at
0x2cf8390 and 0x4671240 preserve errors with nonzero line at +24.

Previously src/node115-chain-name-codec returned None on these paths.
Independent MIT Rust now exposes the syntax code, cursor and position.
The static oracle extracts dispatch, suffixes and error constants from both
bodies and projects stores using the observed order. It reuses the prior
object and position contracts. All 256 starts classified per site, testing
235 invalid leaders, seven truncated prefixes and 1,785 substitutions
per name and offset across four names and two prefixes. 32,432 matched.
Four corrupted outputs rejected. 16 Rust tests passed. Sibling
json-unit-object/check.sh also matched 33,104 cases.

Initial oracle missed table defaults going through the digit test, then
included whitespace as invalid (cursor 13 versus expected 12). Following
that branch and applying the unit reader mask corrected both failures.
No compiled identity, normalization, gate or window claim. Allocator,
unwind, valid wrong types and numeric parsing remain open. Next follow
the indirect type constructor and expected-unit formatter.
