# RE-010 #3920 Exchange inputs to DEX registration

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c4697423844be94ef7b0ad8870af19170ea8234a.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log) records tools, input and output
hashes, ELF VA ranges, FDEs and offline tests. From this revision's root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/exchange-admission/replay.sh`.
Only independently authored Rust runs against synthetic exchange buffers.

Proof of change: Previously request construction needed independent flag,
kind and stamp inputs. AssetRequest::from_exchange in src/dex-registry
now snapshots all three. 0x2c462b8 saves RSI at stack +0x10. At
0x2c46bb4 RDX reloads it. Exchange +0x42ae and +0xb9a feed stack
+0x1e and +0x1f respectively. The qword and dword at +0x60 and +0x68
go to stack +0x140 and +0x148. The indexed branch and successful
constructor converge at 0x2c46d65. The call through 0x64e7c38 takes
pointers to both locals in R9 and RDX.

0x38b3fa1 saves R9 in RBP for RCX at 0x38b4059. The admission
helper indexes the limit by byte one, then compares byte zero
to zero before checking record +0x34. 0x38b3fac separately saves
RDX, reloaded at 0x38b41fe for 0x446bf60. RBP there holds the
stamp pointer for two 8+4 byte copies at 0x446c129 and 0x446c143.
The third lane still uses constant data. See [oracle stores](../oracle-append/README.md).

Test results: Base lacks the constructor. Each locked offline profile
passes 27 tests and two doctests including staged and existing indexed
registration after overwriting the source buffer. Capstone extracts
the four load displacements and sizes from .text at VA minus 0x1000.
Manual data flow determines field roles. All 1024 combinations of four
table indices and 256 flag values match per build. Swapped flag and
kind diverge 1020 times, shifted stamp tail 1024. Truncation returns
None as a safe Rust boundary only. No complete exchange layout,
compiled comparison, normalization, registration or gate claimed.
Next trace the kind copy at 0x2c46cbf through the new pair constructor.
