# RE-002 #11364, RE-010 #3912: unwind records of eight functions around the vote-global executors

Target: node #115 only (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), read as data, never run. Part of #3912.

**Question.** Eight functions got a matched body in the five `RE-010-node115-vote-*` packets named in `steps.tsv`. Do the same builds also give the whole unwind record?

**Result.** Six records are equal in every part: address range, call frame program, CIE, personality routine, exception table and its types. The records of `0x2933d10`
and `0x420fe10` differ only in the number of `DW_CFA_nop` bytes at the end; `results.tsv` gives them the verdict `padding`, not `equal`. The code outside relocation fields
is equal in the same objects. `results.tsv` is read by `tools/unwind_registry.py`.

| Function | Bytes | Packet | Verdict |
| --- | ---: | --- | --- |
| 0x2933d10 | 411 | vote-record-release | padding |
| 0x2c69d40 | 2300 | vote-dex-asset-values | equal |
| 0x38b7c70 | 559 | vote-asset-limit-changes | equal |
| 0x42096d0 | 896 | vote-reference-oracle-changes | equal |
| 0x420fe10 | 681 | vote-global-slots-and-index-flags | padding |
| 0x44da4f0 | 590 | vote-global-slots-and-index-flags | equal |
| 0x55f5e90 | 2300 | vote-dex-asset-values | equal |
| 0x55f6790 | 2300 | vote-dex-asset-values | equal |

## Limits

- LLVM pads the last record of an object to 8 bytes and the others to 4. That explains the two `padding` rows, but it is not shown here: next step is a build with one more function
  behind each of them, as in [RE-002-i11364-unwind-sweep-bridge-last-records](../RE-002-i11364-unwind-sweep-bridge-last-records/README.md).
- 0x55f6790 and 0x2c69d40 are the same compiled function placed at two addresses.
- The builds are those of the packets. The build of 0x2933d10 uses `-Cllvm-args=-import-instr-limit=50`, as its registry row says; the others use no further flags.
- No registry row, owner or gate changes.

## Reproduce

    python3 -B verify.py --check
    python3 -B verify.py --self-test
    python3 -B build.py OUT && python3 -B verify.py --objects OUT     # offline; rustc 1.95.0 with the x86_64-unknown-linux-gnu standard library
