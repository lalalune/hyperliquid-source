# RE-001 #3929 — line writer and backtrace share one environment reader

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision a8ffb358bef960eefd6acf6aaf39cbaff64b1af9. MIT analysis.
Rust 1.95.0 sysroot bitcode under MIT OR Apache-2.0.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12, binutils 2.42. At repository
root, using the locked offline probes and two Cargo target directories

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/lookup-callers
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/../spawn-parent/build.sh"
python3 "$q/check.py" >work/look.log && cmp work/look.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records static comparisons,
FDEs, caller bytes, compiler and placed hex, individual relocation
flip controls, truncation and opcode rejection. No captured code ran.

Proof of change: replace dependency row node115-thinlto-5c9a340
(ELF VA 0x5c9a340..0x5c9a529). Raw 468, previous 477 and now 489/489
equal with no masks. The replay pins the previous registry via spawn-parent.
Keep the three previously placed fields. Resolve PLT32 at +312, +368
and +382 by compiler symbol and census VA using S+A-P. Check the full
linked [reader](../environment-lock/) and [adapter](../cstring-adapters/)
against #115 plus the registered error destructor. No new extent.

Both 18-byte keys observed at 0x464990 and 0x949698 have no interior NUL.
The calls at 0x14c478a and 0x5c8aff1 select RELATIVE slot 0x64e0040.
Both inputs pass the unsigned length bound of 383 and reach the direct
getenv closure at 0x5c81950. At 384 the branch instead selects the
allocating adapter at 0x5c78aa0. An early NUL selects the error path.
The [cadence caller](../../RE-001-node115-foundation-cadence/) tests
the result tag at 0x14c4795 and loads 60.0 from 0x459718 on failure.
The backtrace caller is replayed in full. No first-party equality for
the cadence caller, transitive identity, runtime or gate claim.
Next trace the startup writes feeding the adjacent argv collector.
