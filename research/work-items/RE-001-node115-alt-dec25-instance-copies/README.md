# RE-001 node #115: two more instances of matched functions (foundation-alt, Dec 25)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static comparison only; nothing from the node is executed. No progress gate changes.

Question: after the matching waves of December 23 to 25, which uncovered functions have the code of a matched window?
The search of [RE-001-node115-exact-copy-registration](../RE-001-node115-exact-copy-registration/README.md)
(`search.py --remaining`) lists five with different referents. Three of them, the TWAP checks, are compiled from source in
[RE-006-node115-alt-twap-checks-5a18b30](../RE-006-node115-alt-twap-checks-5a18b30/README.md). These are the other two.

## Result

| Start | Bytes | Raw equal | Code of | Differing referent | Component |
|---|---:|---:|---|---|---|
| 0x3f862c0 | 735 | 711 | 0x3f81d30, seed reader of a perp dex's books over `StrRead` | +0xc3: 0x389b9f0 -> 0x389de90 | dex-registry, vendored-crates |
| 0x4d53a50 | 1,522 | 1,513 | 0x2b91f90, clearinghouse state of one user on one venue | +0x2eb: 0x2370ff0 -> 0x5b87d90 | info-api |

Two complete `.eh_frame` functions, 2,257 bytes. The compiled bodies are those of
[RE-001-i3914-perp-books-seed](../RE-001-i3914-perp-books-seed/README.md) and
[RE-015-i3921-functions-r3b-115](../RE-015-i3921-functions-r3b-115/README.md). They equal the node in all bytes outside the
operand fields. The unwind programs and exception tables also equal those of the matched functions.

## Observations

* 0x389b9f0 and 0x389de90 are both registered as `VecVisitor::visit_seq` with 593 bytes. So 0x3f862c0 reads a vector of another
  element type. That type is not established.
* The row collectors have different code: 0x2370ff0 has 1,262 bytes and 0x5b87d90 has 966. Neither is compared here.

## Limits

* This is the "same compiled body, different referents" class of #11355. No new source was written, and the concrete types
  of the two instances are not established.
* An operand is filled only if both functions reach the same address, or the same offset in their own body. The value comes from the
  matched function's operand, not from the copy. The two differing calls keep the compiled bytes.
* The components are those of the matched windows. The owner table has only leads for both: `crate:serde_json` for
  0x3f862c0 and the risk inventory for 0x4d53a50.
* 0x559ff80 and 0x55a01a0 (538 bytes each) have the decoded code of 0x2a890d0, but that window is an unmatched candidate. They stay open.

## Reproduce

From the repository root, with pyelftools:

```sh
p=research/work-items/RE-001-node115-alt-dec25-instance-copies
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test
python3 -m unittest tests/test_foundation_alt_dec25_instance_copies_115.py
```

`sites.json` pins the registry rows of the matched windows. `offline.log` holds the output.
