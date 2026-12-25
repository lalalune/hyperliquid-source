# RE-002 #11388 fee-history poll unwind transfer

Component evm-rpc, reth-rpc-eth-types. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6f4c5183de0d0cd6555363cb39df9d6193a3db2c. Independent MIT research.

## Reproduce

From the repository root on Linux x86-64 with work/ present, run

```sh
d=research/work-items/RE-002-i11388-fee-history-drop-inlining/poll-unwind-transfer
python3 "$d/replay.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Uses the sibling error-dispatch ELF decoder and its assertions. Versions in
offline.log. Only routes.rs runs as native code (rustc +1.95.0 -O, std only,
no Cargo dependencies). No captured code runs.

## Evidence and result

The parent comparison left the compiler's out-of-line drop behavior unresolved.
Normal calls alone do not identify which obligations survive an unwind.
FDE VA 0x116b71c bounds 0x2a1fd20..0x2a21c6d and points to LSDA 0x250758.
The log includes the raw table, all seven selected call-site lookups by
return PC minus one, and disassembled blocks. Of 43 rows, the four primary
sites select distinct action-zero entries. Assuming cleanup calls return,
each path writes 2 through the saved pointer then calls 0x29e99b0.

| Call VA | Additional calls before the write, in order |
|---|---|
| 0x2a201c9 | none |
| 0x2a20457 | 0x29e7380 only for byte +0x2c8 equal to 3, then 0x29e4c10 unconditionally |
| 0x2a20547 | 0x29e4c10 |
| 0x2a20553 | none |

Child and tables are inferred names from offsets +0x1d8 and +0x160.
The three cleanup calls themselves select action 1 pads calling via
0x64df4c0. The slot implementation is outside this claim.

The Rust event model matched 1024/1024 conditional target instruction traces
over all byte values, including potentially unreachable combinations.
Skipping or repeating the table call and changing the state comparison to 2
were rejected. This checks order and dispatch through the outer call only.
Pointer provenance, helper semantics, full poll equivalence and crate linkage
remain open. No compiled-byte comparison, masks, registration or gate.
Next trace the shared flag-dependent cleanup at 0x2a21ac8.
