# RE-002 #11364 / #3925: unwind record of 0x47fd9b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses.

`0x47fd9b0` (404 bytes, `visit_seq` of serde_core's reader of a pair) is given to vaults by
[RE-001-i3925-vaults-owner-ledger](../RE-001-i3925-vaults-owner-ledger/README.md). Its code has the registered window
`node115-unit-sweep-47fd9b0`, but its `.eh_frame` record had not been compared. Among the 285 decided functions of vaults it was the
only one of which that was true.

Result: the compiled record is equal. [build.sh](build.sh) builds the harness of
[RE-001-node115-foundation-l1-map-serde-visitors](../RE-001-node115-foundation-l1-map-serde-visitors/README.md) with 16
codegen units, the recipe of [RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/README.md). Exactly one compiled
function has the size, the symbol and the registered body. [verify.py](verify.py) takes its record and compares range, call-frame
program (48 bytes), CIE, personality and exception table with the binary: all equal. The function has no personality and no
exception table on either side. The FDE has 64 bytes in the node. Six altered records are rejected.

The place of the record inside `.eh_frame` is not compared. No code window, owner or gate changes.

```sh
P=research/work-items/RE-002-i11364-unwind-vaults-47fd9b0
python3 -B $P/verify.py                 # no compiler
bash $P/build.sh "$(mktemp -d)"         # rustc 1.95.0, about 1 GB
python3 tools/run_tests.py --only tests/test_unwind_vaults_47fd9b0_115.py
```
