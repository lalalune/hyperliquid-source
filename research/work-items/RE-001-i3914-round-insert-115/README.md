# RE-001 · #3914 · Consensus vote insertion, Linux node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component l1-shared per the [inventory](../RE-001-node115-l1-shared-binary-inventory/inventory.tsv).

## Partial result

[build.py](build.py) specializes the [digest insertion probe](../RE-001-i3914-digest-vote-pair-115/README.md)
using the opaque claim tuple from [round pruning](../RE-001-i3914-round-prune-115/README.md).
Both signer keys are 20-byte addresses. The first membership check uses
an L1Map. The roster's quorum predicate is a stand-in to preserve a call
boundary. Refer to the [behavior packet](../RE-008-node115-vote-signature-tracker/README.md)
for decisions. No signing or stake calculation is reproduced here.

| Function | Bytes | Instructions | Calls |
| --- | ---: | ---: | ---: |
| 0x28b1ab0..0x28b2f10 | 5,216 | 1,062 | 39 |
| Rust section a537b870 | 5,250 | 1,065 | 39 |

The compiler symbol retains the sibling driver's name. The first build
identifies the two tree iterators. Two clean builds with these iterators
outlined must agree. The caller still differs in claim staging and loop
layout. It receives no aligned comparison, byte credit or gate change.
[records.json](records.json) pairs calls in instruction order, checks
operand forms and identifies repeated targets. This is a correspondence
hypothesis, not an assertion that the callees or runtime effects all match.

## Helper placement

* The paired searches at +0x5f0 and +0x60d recur at +0xd7e and +0xd90.
  Their compiler bodies match the previous [tree and ring searches](../RE-002-node115-btree-search-keys/README.md).
  One loads the memcmp pointer into rbx. The other calls through its slot
  five times. Resolving the unique ELF GLOB_DAT slot gives 317/317 at
  0x1d655e0 and 775/775 at 0x24cce40, gains of 4 and 20 bytes.
* The call at +0x1340 reaches 0x234ab40. Reuse the [existing Rust collector](../RE-002-node115-dep-recovery-map-writers/README.md)
  with stand-in row types. Its two tree steps use the round iterator from
  the caller at +0x765. The remaining six destinations come from the placed
  digest history collector at 0x2376960. This cross-copy placement depends
  on linked evidence. It yields 834/834, a gain of 30 bytes.

The three comparisons retain their previous candidates. Only rust-alloc
gains matching bytes. Neither node nor probe is executed.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
the pinned node and a writable work/ directory.

```sh
p=research/work-items/RE-001-i3914-round-insert-115
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_l1_shared_round_insert_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
