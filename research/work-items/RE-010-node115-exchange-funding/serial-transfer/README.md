# RE-010 #3919 exchange funding transfer through single-account dispatch

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e511432e6295c37c13c8cd0db02840834d9b02f6. MIT offline probe.

## Reproduce

From repository root with Python 3.12.3, binutils 2.42 and Rust 1.95.0

    d=research/work-items/RE-010-node115-exchange-funding/serial-transfer
    bash "$d/run.sh" > work/serial.log
    diff -u "$d/offline.log" work/serial.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --offline --locked --manifest-path src/node115-funding-settlement-user/Cargo.toml --target-dir work/i3919/test

## Evidence

Change types: non-ui

Proof of change: Parent settlement.py supplied a precomputed mapper result
at ELF VA 0x3d9cb20. Here the parent supplies account setup only. Start
at 0x2bdfda9 with a 64-entry ascending ring extended to 144 via the
0x2dc13a0 insertion interpreter. One exchange pair and empty scratch
select the first settlement call. The moved header survives timestamp
reuse of its source. Slot 0x64e78a8 resolves to 0x44770f0. Follow the
closure through 0x3c6d940 and 0x3d9cb20 into 0x3ebf5a0. Half the
one-account count rounds down below r8=1, reaching the direct mapper
call at 0x3ebf619. Verify the identical moved pointer at user entry
rsp+8 after 0x391419a. Stop on return at 0x391419f.

Test results: 290/290 rows match Rust at both optimization levels.
143 records use one root, 15 intermediate and 127 leaf values. One
zero and 146 misses leave all four balances and accumulators intact.
Three mutations to header copy, closure storage and mapper argument
failed their stated checks. Four focused Rust tests passed.

Runtime logs: [offline.log](offline.log) includes hashes, FDEs, relocation,
bytes and unsigned key, count, rate bits (zero if absent), total payment,
cross balance and three accumulator words. Static interpretation only.
0x5bbd780 supplies a synthetic pointer chain with worker count four.
Allocation and copies inherit parent contracts. No threading, unwind,
compiled identity, masks, registration or gate claim. Next follow the
mapper result through collection and reduction back to the exchange.
