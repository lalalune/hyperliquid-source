# RE-012 #3911 Unwind routing for RPC LZ4 short-input errors

Transport on Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 07b59d9a1c4583f69409032951fbcef698fd5f3d.

## Reproduce

Use the [dispatch](../rpc-error-dispatch/README.md) inputs and locked
Rust 1.95.0 builds in work/lzproof. From root, for a second pair
use a fresh work/cleanup3911 and the same Cargo registry cache.

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-error-unwind
export PYTHONPATH=$PWD/work/lzproof/py
python3 -B "$q/check.py" >work/lzproof/uw.log
cmp "$q/offline.log" work/lzproof/uw.log
mkdir -p work/cleanup3911/work/lzproof
cp work/lzproof/{0.11.6,anyhow}.crate work/cleanup3911/work/lzproof/
ln -s "$PWD/artifacts" work/cleanup3911/artifacts
(cd work/cleanup3911 && bash "../../$q/../rpc-error-dispatch/build.sh" &&
 python3 -B "../../$q/check.py" >uw.log)
cmp "$q/alternate.log" work/cleanup3911/uw.log
```

## Evidence

Change types: non-ui

Test results: Both pairs agree on the call routing and comparison
totals for unwind data. No probe or captured program execution.

Proof of change: The prior cleanup comparison established code edges
but left exception selection open. Decode zPLR, follow PC-relative
LSDA pointers, decode ULEB call ranges and require each complete call
inside its protected range. ELF VAs and lengths below exclude trailing
alignment after the action/filter or call-site table.

| Function | LSDA | Bytes | Calls with pads | Landing pads |
| --- | --- | ---: | ---: | --- |
| 0x4775d40 | 0x34e444 | 25 | 2 | +142, +170 |
| 0x477a940 | 0x34e604 | 12 | 1 | +45 |
| 0x477aa80 | 0x34e638 | 12 | 1 | +45 |
| 0x47795c0 | 0x34e52c | 41 | 4 | +253, +212, +247, +310 |

The allocation error call has a cleanup path into the constructor's
tag check. Both object drops select the release path after a throwing
LazyLock drop. The two normal frame loops enter distinct remaining-frame
loops on unwind. The three action-1 pads all call through 0x64df4c0
(panic_in_cleanup in the Rust link). The common 32-byte CIE at
0x103d604 matches after placing the indirect personality reference.
Slot 0x64efa28 resolves to 0x5cad7b0. Its role follows from the source
symbol, its implementation remains untested.

Runtime logs: [original](offline.log) and [longer path](alternate.log).
The second build location shifted source addresses. The prerequisite
cleanup's full log cmp failed across roots. Its raw RELATIVE equality
changed from 65 to 67 of 96, with 96/96 placed in both. Preserve
root-specific logs. The TypeId disagreement remains.

## Comparison and limits

All 90 LSDA bytes agree directly across 13 ranges. Each byte flip
fails equality. Three full FDEs improve from 167 to 200/200 bytes
placing CIE distance, PC and LSDA fields only. Moving each LSDA one
byte fails. No masks. Constructor FDE 0x12c7b1c is 40 bytes against
44 compiled. Its 19 instruction bytes agree with the source prefix,
followed only in source by four DW_CFA_nop bytes. Keep this mismatch
out of the full-record count. The 156 common CFI bytes overlap these
records. No additive code credit or gate. Review the four LSDA ranges
and three same-size FDEs for data registration if supported. Next
trace the parent 0x477f8c0 decoder's unwind selection for From.
