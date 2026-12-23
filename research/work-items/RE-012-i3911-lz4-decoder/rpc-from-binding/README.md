# RE-012 #3911 Which constructor does the RPC From twin select?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source revision 467ba3d4562563c990a02857127cfc590bef3e9d.

## Reproduce

Follow [dispatch](../rpc-error-dispatch/README.md) for the two locked
offline Rust 1.95.0 ThinLTO links and pyelftools 0.32. From project root

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-from-binding
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" >work/from.log
cmp work/from.log "$q/offline.log"
```

## Evidence

Change types: non-ui

Proof of change: node115-fde-twin-4775f10 leaves destinations unverified.
In ELF VAs, decoder call 0x477ffcb enters [0x4775f10,0x4775f3b).
Both this body and 0x14cc950 call through 0x64e00b8 to 0x5c8afb0.
Only the former calls 0x4775d40, requesting 80 bytes and selecting
0x6496b38. The twin calls 0x14cc1b0 requesting 72. The dispatch replay
compares the full constructor and six slots. Infer DecompressError from
the isolated Rust prefix conversion. The zR CIE at 0xca6ed8 has no LSDA
encoding and From has no local landing pad. Its caller's exception
selection is separate.

Test results: [offline.log](offline.log) records both links, target
bytes and relocations. Both improve from 38 to 43/43 code bytes with
GOTPCREL and PLT32 placement and 33 to 40/40 FDE bytes with CIE distance
and initial PC placement. CIE agrees directly (24 bytes). No masks.
Every placed byte flip and the alternative constructor fail comparison.
Placement assumes observed addresses. Static only, no executable run.

## Limits

Review the twin attribution and FDE 0xf00388 for registration after
overlap checks. No added code denominator or gate. Backtrace capture
is 306 versus 412 bytes in these links, excluded despite the symbol
binding. TypeId still differs. Next test constructor FDE alignment across
Rust object partitions.
