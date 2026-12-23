# RE-012: signer count of a signed upload, 0x14c2d90

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component foundation. Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. The harness is compiled, never run, and has no shell, file or network code.

## Result

| Function | Bytes | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | --- |
| 0x14c2d90 | 1,491 | 1,427 of 1,427 | 16 | equal |

[The harness](harness/src/main.rs) is built by an ordinary `cargo build --release` (Rust 1.95.0, ThinLTO, 16
units, overflow checks), without forced compiler decisions. Only this function is claimed.

## What the function does

Arguments: the chain byte and a set of 20-byte signers.

1. The chain selects one of two lazy records, 0x64efc80 for chain 3 (mainnet) and 0x64efcb0 for the others, and starts
   it on first use.
2. It walks the given set and counts the members that are also in the signer set of the record.
3. It returns whether the count is at least the number stored next to that set.

The only call is at 0x1507d6e in 0x1507680, the second signature check of
[the signed downloads](../RE-012-i3912-signed-indexed-download/). The meaning of the two checks is in
[the earlier packet](../RE-012-node115-gossip-signer-quorum/).

## What the source form decides

| Form | Result |
| --- | --- |
| record borrowed before the loop, signer passed by value to the lookup | equal |
| record read inside the loop, or signer passed by reference | not equal |

## The two callers are not matched

The harness also has both checks, because their types and calls give this function its instance. They are not
equal to the node and are not registered.

| Function | Node | Harness | Difference |
| --- | ---: | ---: | --- |
| 0x1506e40 | 2,110 | 2,086 | mnemonics 0.977 alike |
| 0x1507680 | 2,040 | 2,068 | mnemonics 0.534 alike |

For 0x1506e40 the remaining difference is one value. The node keeps the first stored error twice: in rbp, and
at [rsp+0x90], which is written with rbp at +0x72, +0x90 and +0x619 and read only by the landing pad at +0x7ff.
The harness keeps one copy, so its frame is 0x198 bytes in place of 0x1a8. More than 150 ways to write the
recording of the first error (assignment, `take`, `or`, `get_or_insert`, `match`, separate options, iterator
adapters) were compiled without giving this second copy together with the rest.

## Check

[check.py](check.py) compares every byte outside the relocation fields and the complete unwind record, and
resolves each field: both lazy records, the four Locations by file, line and column, and five callees. The three
callees that the harness compiles equal the node body outside their fields. See [offline.log](offline.log).
All 20 controls (changed bytes, exchanged callees, changed operands) are rejected.

```sh
P=research/work-items/RE-012-i3912-upload-signer-quorum
python3 -B $P/check.py --build work/quorum-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_upload_signer_quorum_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the Cargo cache.

## Limits

Names of types, fields and functions are inferred. The initialisers of the two records are placeholders.
Placement of relocated operands in a whole ELF is not claimed. No gate changes.
