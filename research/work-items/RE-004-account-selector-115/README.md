# RE-004 #3908 · Which accounts enter the scan at 0x4479a20?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9cc2f31206. The [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
places ELF .text FDE [0x4479a20, 0x4479c89) with assets. The
[double claims](../RE-001-node115-function-owners/double-claims.tsv)
include exchange. The +0x60 table and +0x110 membership offsets also
occur in [the account writers](../RE-004-account-credits-115/).
Count this selector once. The scope ends at the processing calls.

## Reproduce

Use the repository root on Linux x86-64 with the checked image, rustc
1.95.0, the vendored sources and the locked dependencies from
src/node115-risk-spot-keyed-refresh. [replay.sh](replay.sh) gives the
offline build, compiler flags and two independent object comparisons.
Only the authored tests execute. [offline.log](offline.log) records
versions, input hashes, tests and comparison results.

```sh
p=research/work-items/RE-004-account-selector-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4479a20 --stop-address=0x4479c89 "$b"
objdump -d -Mintel --start-address=0x3dbd970 --stop-address=0x3dbda72 "$b"
objdump -d -Mintel --start-address=0x37c5980 --stop-address=0x37c5b96 "$b"
objdump -d -Mintel --start-address=0x2bf3415 --stop-address=0x2bf3431 "$b"
```

## Observations

Nine checked RIP-relative calls use the RELATIVE slot 0x64e79d0.

| Caller FDE start | Call instructions |
| --- | --- |
| 0x2bf2ed0 | 0x2bf342b, 0x2bf5994, 0x2bf6e11 |
| 0x54cfa90 | 0x54d0041, 0x54d2ab4, 0x54d3c59 |
| 0x54d57b0 | 0x54d5d6c, 0x54d875a, 0x54d991a |

At the first three calls EDX is 2, 2 and 3 respectively. R8 is null
on the first and points to stack storage on the next two. R9D is
cleared each time. The selector saves DL and CL together and forwards
their address. It does not branch on either byte.

* Non-null R8 always selects that tree, even when empty. It passes
  the iterator to 0x3dbd970 then enters 0x457c920.
* With null R8, zero R9B and a clear byte at owner +0x140, it uses
  the tree at +0x110. The collector is the same. The next destination
  is 0x457c470. In both cases the vector precedes the +0x60 table
  reference, two-byte input reference, +0x148 reference and owner.
* Otherwise the call to 0x3c6df60 takes the pair at +0x68 and +0x70
  and a reference to the remaining context. The return's first word
  selects a tree for the signed minimum and a ring otherwise. The
  selector forwards an owning iterator and two absent inner iterators
  to 0x451e9b0. That callee copies 136 bytes at 0x451e9c8..0x451e9d6.

## Reconstruction and controls

[selector.rs](selector.rs) projects the table as 152-byte entries,
the two ordered key sets as maps from 20-byte keys to unit and the
full input as a slice. Passing two integer words instead produced
MOVAPS at 0x4479bc3. The slice reproduces MOVUPS there. The separate
iterator and storage wrappers preserve the register assignments.
The tests check offsets, input precedence, empty selections, both
overrides, iteration order, forwarded context and both collection forms.
Only tests supply downstream implementations and interpret the output.

The exported collection and iteration interfaces keep both the vector
return and the unit reference observable. A key-only projection dropped
the ADD RDX,0xe8 at 0x37c5b4d and produced 527 bytes for the step.
The retained comparison follows the actual two object edges from the
selector through collection to iteration. [check_selector.py](check_selector.py)
validates the STT_FUNC and actual FDE extents, decodes the operands and
places only four-byte PC32, PLT32 and GOTPCREL fields with addend −4.
It checks repeated symbols, target slots, the unwind PLT entry and
both navigate.rs coordinates. CFI agrees outside link fields with
exactly four extra DW_CFA_nop bytes in the collector object. The
personality displacement is excluded. The two LSDA payloads agree.

| VA | Raw equal | Fields | LSDA bytes | Masked matches | Rejected mutations |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x4479a20 | 596/617 | 6 | 0 | 1 | 623 |
| 0x3dbd970 | 234/258 | 6 | 20 | 1 | 264 |
| 0x37c5980 | 518/534 | 4 | 16 | 3 | 538 |

Each target byte flip and each one-byte destination shift failed.
After placement every instruction byte agrees. [records.json](records.json)
retains target bytes, raw comparisons, fields, frames, callers and
gaps. [bodies.bin](bodies.bin) contains just the unplaced selector.
The two collection dependencies receive no new windows or twin credit.

## Limits

The two input bytes, table entry contents, 48-byte row contents and
output type remain projections. The four six-byte forwarding functions
stand in for 715, 715, 383 and 300 bytes respectively. No claim for
the downstream computation, allocator, diagnostic data identity,
personality implementation or final linked ELF. No vtable operand
in the selector. No gate requested. What distinguishes the processing
closures behind 0x457c920 and 0x457c470?
