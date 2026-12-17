# RE-005 #3912 · GovVote reply producers

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis base `0b0fa77c62b83d4ce00b055f5b9206c3a60bbaac`.
The [prior question](before.log) comes from the last two lines of the
parent README at `71bddb6527c759ccd8aa920c335549740fc0d0f0`.
The static trace finds **two normal reply tags** for 0x46e5ab0.
The earlier synthetic bytes 2 and 255 exercise the consumer only.

## Evidence

All addresses are linked ELF VAs. At 0x44f5841 the GovVote method loads
RSI from rsp+0xc0 (push plus 0xb0 frame, hence entry rsp+8). Its call at
0x44f5853 gives 0x46e5ab0 a reply buffer in RDI and the record in RDX.
The helper saves RSI in R14 and RDI in RBX, then calls 0x442fe20 on the
record at 0x46e5acc. The digest wrapper stores 1 at 0x442ff88 or 0 at
0x44300fd. The test at 0x46e5ad1 separates two producers.

* Wrapper tag 1 takes 0x46e5b18. The local conversion calls 0x4303490,
  stores RAX at reply+8 and writes tag 1 at 0x46e5c51.
* Wrapper tag 0 copies the 32 bytes at rsp+0x61 to rsp+0x90. At
  0x46e5b00 the call receives the original reply pointer, saved seventh
  argument and copied bytes in RDI, RSI and RDX. Slot 0x64e0ad8 has
  R_X86_64_RELATIVE addend 0x1536a90. Only the epilogue follows.

The [shared recovery routine](../../RE-010-node115-action-public-recovery/README.md)
reads eight qwords and a byte from RSI and two vectors from RDX. This
identifies argument seven as the signature pointer and the copy as the
digest. Success stores 16+4 bytes at reply+1 and +17 and writes 0 at
0x1536efc. Failure paths pass 3 or 6 to 0x14cca30, store its result at
reply+8 and write 1 at 0x1536f1d. Thus 0x44f5858 routes both error
sources to status 0x7e and only recovered addresses to 0x1a2.

## Reproduce

From the repository root with GNU binutils and Python 3.12, run

```sh
make index fde-index
p=research/work-items/RE-005-node115-variant-b8-gov-vote/replies
python3 "$p/check.py" > work/3912-replies.log
diff -u "$p/offline.log" work/3912-replies.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline results](offline.log) include selected raw instructions, tool
versions, FDEs, relocation and signed table destinations. The checker
disassembles four complete unwind ranges, walks both conditional edges
in the three producers and tracks byte stores through normal returns.
It rejects five mutations of the decoded instructions. No masks or
captured execution. FDEs bound inspection only. Register provenance and
payload interpretation include manual analysis. The walk assumes ABI
preservation, valid enum inputs (six formatting arms at 0x7d84a4) and
ordinary call fallthrough except for explicit recovery tag propagation.
It excludes unwinding and does not prove input feasibility, Rust equivalence
or a gate. Next check whether the GovVote digest builder can actually
trigger the local conversion on valid records.
