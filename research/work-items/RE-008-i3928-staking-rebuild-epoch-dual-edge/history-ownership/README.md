# RE-008 #3928 Snapshot history ownership in the epoch writer

Staking, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e878a1d6252b0300dfe136da3fba718a5b8425ef. Static ELF VAs.
MIT replay, sibling history-insert Rust and existing locked dependencies.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0. Build parameters and generated Rust hashes in offline.log.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/history-ownership
python3 -B "$p/check.py" >work/i3928/h2
cmp "$p/offline.log" work/i3928/h2
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui

Proof of change: history-insert stopped at the 1498 vs 1294 insert mismatch.
Follow the actual writer archive's insert relocations into its own cleanup
symbols. Target calls at 0x3cdae5d and 0x3cdaefe select tree destruction,
0x3cdb00a, 0x3cdb017 and 0x3cdb204 select slice destruction. Search at
0x3cdae9a shares the reader body. These roles are inferred from Rust symbol
bindings and full instruction comparisons. No positional alignment of the
two insert bodies is claimed.

Test results: both builds produced identical records. FDE lengths checked.
Each operand is placed as signed S-4-P (type 4 direct or type 9 GOT slot).
No masks. The first slice deallocation uses a RIP load into r15 at +30,
then call r15. A call-only GOT check failed here. Relative slots
0x64df4a0 and 0x64df4c0 resolve to 0x635de30 and 0x1680cab.

| ELF VA | inferred role | raw | placed | fields |
|---|---|---:|---:|---:|
|0x3932f00|tree drop|181|205/205|6|
|0x4536920|history slice|268|308/308|10|
|0x4551810|ring search|283|283/283|0|
|0x38f2e30|tree guard|89|97/97|3|
|0x4536170|history pair|193|225/225|8|

Runtime logs: offline.log contains both objects' function hex, target hex,
field plans and corruption checks. Each byte flip, destination shift and
one-byte truncation failed equality. No captured execution.

## Limits

These five VAs already occur in foundation-map-search and alt-decode3.
The result connects them to the writer build. No registration or gate.
Four inferred callees differ in extent (Rust/target): 0x3906900 958/938,
0x38f6d60 1265/1277, 0x3934c80 1053/1065 and 0x452bde0 934/308.
No credit for these bodies, external endpoints, unwind tables or ELF layout.
Next test inlining of the nested validator key iterator at 0x452bde0.
