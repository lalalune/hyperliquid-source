# RE-012: download and checks of a signed artifact, four instances

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component foundation (called by the
node-runtime function 0x15a20a0). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. The harness is compiled, never run, and has no shell, file or network code.

## Result

| Function | Content type | Bytes | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | --- | ---: | ---: | ---: | --- |
| 0x1585990 | visor metadata | 2,476 | 2,256 of 2,256 | 55 | equal |
| 0x1586340 | node metadata | 2,511 | 2,291 of 2,291 | 55 | equal |
| 0x1586d10 | publisher binary metadata | 2,526 | 2,306 of 2,306 | 55 | equal |
| 0x15876f0 | hotfix metadata | 2,502 | 2,274 of 2,274 | 57 | equal |

10,015 bytes. All four come from one generic function in [the harness](harness/src/main.rs) and an ordinary
`cargo build --release` (Rust 1.95.0, ThinLTO, 16 units, overflow checks), without forced compiler decisions.
The content types are those of [the typed readers](../RE-009-node115-indexed-artifact-typed/), one reader
for each instance.

## What the function does

Arguments: the chain byte, the expected index and an optional path.

1. With a path, the address is `<server>/<path>`. The server is the optional string at +0x130 of the lazy
   settings 0x64f0210, or the default of the chain. Chains 0 and 1 have `dummy-url`.
2. Without a path, chains 2 and 3 ask a fixed publisher address on port 4005 with request kind 3 and a
   connect timeout of 5 seconds. The other chains give `invalid url`.
3. 0x1535e50 runs the prepared request under the name `download_signed_indexed_upload` and returns the text,
   which is read as `hvs`, `a` and `b`.
4. BLAKE3 of `hvs`, written out again as JSON, is checked with list `a` by 0x1506e40 and with list `b` by
   0x1507680. Failures are `invalid signatures (a)` and `invalid signatures (b)`.
5. `hvs` is cloned and read as the typed content. Its index must equal the expected one, otherwise the error
   is `invalid index: {} != {}` with the found index first.
6. The upload and the typed content are returned.

## What the source form decides

Sizes for node, visor, publisher binary and hotfix content.

| Change from the harness | Bytes | Observation |
| --- | --- | --- |
| none | 2,511 / 2,476 / 2,526 / 2,502 | equal |
| hash function in the crate of the caller | 2,469 / 2,437 / 2,484 / 2,457 | the first hash call has a landing pad of its own |
| expected index not copied before the comparison | 2,376 / 2,364 / 2,391 / 2,414 | the node stores it a second time after the typed read |
| typed read and comparison in the function body | 2,453 / 2,452 / 2,453 / 2,459 | the node has them in an inner function or closure |
| `bail!("invalid url")` in place of a small error function | same sizes | two landing pads are exchanged |
| request without a path in one literal | same sizes | the absent timeout is stored first, the node stores it last |

arrayvec 0.7.8 in place of 0.7.9 leaves this function equal only while the hash function is in another crate;
the harness locks 0.7.9.

## Check

[check.py](check.py) compares every byte outside the relocation fields and the complete unwind record. It
resolves each field and compares what it names: texts by content, the table of default servers entry by entry,
the jump table arm by arm, the Location by file, line and column, and the vtable by drop, size and alignment.
Each callee has one address and each address one callee. 18 of the 25 callees compiled here equal the node
body outside its own fields. [offline.log](offline.log) lists the other seven: they are placeholders
(0x1506e40, 0x1507680, 0x1535e50) or are inlined differently in the harness.

Controls: 212 changed bytes, exchanged callees and changed operands are all rejected.

```sh
P=research/work-items/RE-012-i3912-signed-indexed-download
python3 -B $P/check.py --build work/signed-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_signed_indexed_download_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the
Cargo cache.

## Limits

Names of types, fields and functions are inferred, except the texts and the three keys. Whether the index
comparison was a closure or a function is not decided. Only one of the settings and one of the four request
kinds are used here. The two signature checks are placeholders. Placement of relocated operands in a whole ELF is
not claimed. No gate changes.
