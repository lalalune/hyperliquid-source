# RE-015 #3909 · Callers of the freeze-height path initializer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [parent packet](../README.md) identifies the path builder at
`0x5620340`. Two ABCI callers can reach it indirectly through the same
lazy value. The owner and Rust names remain inferred.

## Static edges

[static.log](static.log) records linked VAs. Both loads use GOT
`0x64ebc88`. RELATIVE relocations resolve it to the cell at `0x64fdd00`
and the cell's first word to `0x5620340`. The initial state at cell +0x18
is 3. Zero at this offset bypasses the cold branch.

| Caller FDE start | Cell load | Cold call | Vtable in RCX | Callback | Initializer call |
|---|---|---|---|---|---|
| 0x5443930 | 0x5443ab7 | 0x544490c | 0x64aa728 | 0x5613960 | 0x5613982 |
| 0x59ec200 | 0x59ec3b5 | 0x59ed51e | 0x64b8078 | 0x5a2bff0 | 0x5a2c012 |

Each cold site passes the state address in RDI, 1 in ESI and a pointer
to a stack slot containing the cell pointer in RDX. Slot `0x64df9f0`
resolves to Once::call at `0x5c87d50`. With state 3 the successful
compare-exchange goes to `0x5c87e28`. The code restores RDX's saved value
into RDI, restores the vtable into RAX and calls **[RAX+0x20]** at
`0x5c87e44`. The two +0x18 entries would select different callbacks.
Each selected callback follows two loads to the cell, clears the captured
slot, checks the pointer and poison byte, then calls [RBX] through the
cell's first word. This establishes an initialization path. Runtime
ordering, frequency, caller identity beyond these FDEs and the behavior of
other waiters remain unverified.

The periodic state path has a separate call at `0x38d8292` via
`0x64e9568` to `0x38d8100`. The [original caller mismatch](../../RE-015-node115-periodic-abci-state-path/README.md)
is preserved. Neither caller is credited here.

## Registry replay

[Wave 2](../../RE-009-i3923-abci-relocations-wave2-115/README.md)
placed three fields in the freeze path (record 537) and six in the
periodic path (record 203). The tests check the original evidence
in `prior_candidate`, the placed slice digest and the exact surviving
relocation fields. [offline.log](offline.log) includes both original
path failures and the complete corrected run. The freeze object was
rebuilt. The periodic harness used its committed compiler output.
No captured execution, new byte credit or full-scope gate change.

## Reproduce

From the root with `make index fde-index` outputs, pyelftools and
rustc +1.95.0 available, run these commands. The excerpts remove trailing
symbol hints. No instruction bytes are masked.

```bash
set -eu
node=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $node" | sha256sum -c -
objdump --version | head -1
readelf -rW "$node" | grep -E '^000000000(64e9568|64ebc88|64fdd00|64df9f0|64aa7(40|48)|64b809[08]) '
objdump -s --start-address=0x64fdd00 --stop-address=0x64fdd20 "$node"
grep -E '^0x(38d8100|38d8240|5443930|59ec200|5620340|5c87d50|5613960|5a2bff0)\s' work/index/node-115-fde.tsv |cut -f1-3
show(){ objdump -wd -Mintel --start-address="0x$1" --stop-address="0x$2" "$node" |sed -nE '/^ [0-9a-f]+:/{s/ <.*$//;p;}'; }
show 38d8240 38d8416 |grep '^ 38d8292:'
show 5443930 5444cb0 |sed -n '/^ 5443ab7:/,/^ 5443ac4:/p; /^ 54448db:/,/^ 5444912:/p'
show 59ec200 59ed8e5 |sed -n '/^ 59ec3b5:/,/^ 59ec3c2:/p; /^ 59ed4ea:/,/^ 59ed524:/p'
show 5c87d50 5c87f6c |sed -n '/^ 5c87d61:/,/^ 5c87dad:/p; /^ 5c87e28:/,/^ 5c87e4a:/p'
show 5613960 56139ae |sed -n '/^ 5613965:/,/^ 5613982:/p'
show 5a2bff0 5a2c03e |sed -n '/^ 5a2bff5:/,/^ 5a2c012:/p'
PYTHONPATH="tests:tools:${PYTHONPATH:-}" python3 -B -m unittest -v test_constants_freeze_abci_height_path_115 test_constants_periodic_abci_state_path_115
(cd research/work-items/RE-015-node115-freeze-abci-height-path/lazy-callers && sha256sum -c MANIFEST.sha256)
```
