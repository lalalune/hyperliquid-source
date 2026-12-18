# RE-011 · #3918 · Signed transaction MessagePack Vec envelope

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
EVM Slice B, bx_kg44v4m7_agent-2, base 73559e0fb. This packet and
fp-evm.json cover the previously unregistered caller of the five
[price](../RE-011-i3918-evm-vec-price-2331e60/) and
[dynamic fee](../RE-011-i3918-evm-vec-dynamic-23326f0/) serializers.
The MIT harness adapts the [Write envelope](../RE-011-i3918-evm-envelope-2336a80/)
and imports the original tx-write packet's compiler and ELF readers.

## Observations

The complete .eh_frame FDE spans ELF VAs [0x2336410, 0x2336a72).
The flag at +27 selects 0x82 or 0x92. The first key test compares
against one at 0x233645a. The second compares against zero at 0x23364c6.
The call at 0x23364b7 passes +0xe0 to 0x298e9f0. Both key paths
load the same relative jump table at 0x5ea7d0, via 0x233651e and
0x2336535. Each arm writes 0x81, then a fixstr name and passes +16.

| Tag | Immediate key | Arm VA | Call VA | Destination |
|---:|---|---|---|---|
| 0 | Legacy | 0x2336545 | 0x23365a8 | 0x2331e60 |
| 1 | Eip2930 | 0x233671c | 0x2336780 | 0x2332ac0 |
| 2 | Eip1559 | 0x2336634 | 0x2336698 | 0x23326f0 |
| 3 | Eip4844 | 0x23366a8 | 0x233670c | 0x2333450 |
| 4 | Eip7702 | 0x23365bc | 0x2336620 | 0x2333850 |

## Interpretation and limits

The named keys are signature and transaction. Compact output omits
both but retains the inner variant map. A bool models valid flags.
A plain bool test for the first key differed at offsets 0x4e and 0x4f.
Testing its byte against one reproduced that branch. A second Vec
element type keeps the reserve layout arguments visible. The trace
sink models external calls. Signature and payload layouts beyond
the observed offsets, callee implementations, invalid flags, allocator
behavior, linked addresses and unwind equivalence remain open. Next
check the transaction input writer. No gate change.

## Evidence

Change types: non-ui

Proof of change: One relocation-qualified body. 1,523/1,634 raw bytes
agree and all 1,522 non-relocation bytes agree. The 28 four-byte
operands comprise 26 PLT32 direct calls and two PC32 table references.
The verifier checks eight bijective bindings, all five table labels
against the compiler's section addends and the inline keys.
[records.json](records.json) preserves raw differences and hashes.
bodies.bin is the unmodified Rust function section.

Test results: Two tests cover both modes, all five tags, 33 capacities,
preserved prefixes and both failure points. The rebuild rejects a changed
count, key, flag test, swapped call targets and an altered jump table.

Runtime logs: [offline.log](offline.log) records the offline checks.
The object build uses rustc +1.95.0 --edition=2021 --crate-type=bin
--emit=obj -O -Ccodegen-units=1 tx.rs. No captured code runs.
From this directory with pyelftools 0.33 run

```sh
CARGO_TARGET_DIR=../../../work/b3918/cargo cargo +1.95.0 test --offline --locked
python3 -B verify.py --rebuild
sha256sum -c MANIFEST.sha256
```
