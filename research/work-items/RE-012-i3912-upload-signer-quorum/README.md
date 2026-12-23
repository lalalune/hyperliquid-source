# RE-012: signer checks of a signed upload, 0x14c2d90 and 0x1506e40

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component foundation. Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. The harness is compiled, never run, and has no shell, file or network code.

## Result

| Function | Bytes | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | --- |
| 0x14c2d90, signers in the second list | 1,491 | 1,427 of 1,427 | 16 | equal |
| 0x1506e40, first signature check | 2,110 | 1,970 of 1,970 | 35 | equal |

[The harness](harness/src/main.rs) is built by an ordinary `cargo build --release` (Rust 1.95.0, ThinLTO, 16
units, overflow checks), without forced compiler decisions. Only these two functions are claimed.

## What the functions do

0x14c2d90 takes the chain byte and a set of 20-byte signers. Chain 3 (mainnet) selects the lazy record 0x64efc80,
the others 0x64efcb0. It counts the given signers that are also in the signer set of the record, and returns
whether the count is at least the number stored next to that set. The only call is at 0x1507d6e in 0x1507680.

0x1506e40 takes the chain byte, the signatures and a hash. It is called at 0x1585f7f by
[the signed downloads](../RE-012-i3912-signed-indexed-download/) and its three sisters.

1. 0x14cd400 gives the first list of the chain.
2. Each signature is recovered by 0x1536a90. A signer outside the list gives the error `invalid voter: {}`,
   a listed one goes into a second set, so repeated signers count once.
3. Failures are counted, and the first one is kept with its signature. Later errors are dropped.
4. With a failure one warning is printed: `failed to recover voters, first error: {}` with the number of failures
   and the first bad signature. Every value in the text is limited to 10,000 bytes.
5. The result is whether three times the signers is more than two times the list, in 128 bits.

The chain policies are in [the earlier packet](../RE-012-node115-gossip-signer-quorum/).

## What the source form decides

| Change from the harness | Bytes of 0x1506e40 | Observation |
| --- | ---: | --- |
| none | 2,110 | equal |
| program name (0x64f0190) read by a function of the same crate | 2,074 | its atomic load keeps the first error from being kept twice, frame 0x198 in place of 0x1a8 |
| final condition passed by value, not by reference | 2,118 | the list length is read before the loop |
| `is_none()` tested after the failure count is raised | 2,110 | two register clears are exchanged at +0x7e |
| no explicit drop of later errors | 1,975 | landing pads differ |

For 0x14c2d90 the record is borrowed before the loop and the signer is passed to the lookup by value.

## The second check is not matched

`second_quorum` in the harness stands for 0x1507680 and gives 0x14c2d90 its caller. It is not equal and not
registered: 2,051 bytes in place of 2,040, mnemonics 0.987 alike. The node keeps the failure count in one stack
slot (+0x16c to +0x17f), the harness also has a copy of it.

The cause was narrowed by a diagnostic build only. With `-dom-tree-reachability-max-bbs-to-explore=24` (default 32)
the harness gives all 2,040 bytes outside the fields. LLVM then does not see that the print cannot reach the
loop. So the node probably had more blocks after the warning when that pass ran. Which source gives them is open.

## Check

[check.py](check.py) compares every byte outside the relocation fields and the complete unwind record, and
resolves each field: lazy records, texts, vtables, Locations by file, line and column, and callees. 17 of the 20
functions compiled here that are called equal the node body outside their fields. The other three are
placeholders (0x14cd400, 0x150d0c0, 0x1536a90). See [offline.log](offline.log). All 55 controls (changed bytes,
exchanged callees, changed operands) are rejected.

```sh
P=research/work-items/RE-012-i3912-upload-signer-quorum
python3 -B $P/check.py --build work/quorum-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_upload_signer_quorum_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the Cargo cache.

## Limits

Names of types, fields and functions are inferred. Which functions share a crate is inferred from the table above.
The initialisers of the lazy values are placeholders. Placement of relocated operands in a whole ELF is not
claimed. No gate changes.
