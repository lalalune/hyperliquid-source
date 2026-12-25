# RE-010 #3919 Funding cleanup caller recovery

Exchange, MIT. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working and reference revision 61f60e60bd68fbb0efc1999fa3d7259dbe392036.

## Reproduce

From root, Python 3.12.3, offline static interpretation only

    p=research/work-items/RE-010-node115-exchange-funding/key-recovery
    bash "$p/run.sh" > work/recovery3919
    cmp "$p/offline.log" work/recovery3919
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-unwind restored snapshots between handlers.
Here the snapshots only check the results. Decode the RSP-based
CIE at ELF VA 0x103d604 and each selected FDE through the instruction
at return IP minus one. Check each offset against the ordered
pushes independently decoded from the prologue. Recover RIP and
saved registers from the interpreted stack. Carry unchanged
nonvolatile registers through and poison volatile inputs to pads
except the injected exception pointer. Use the recovered return IP
to select the next action. Initial return address 1 is a sentinel.

Runtime logs: offline.log includes frame and exception bytes, push
instructions, landing tails, recovery rows, releases and input hashes.
At 0x4f3a4d6 and 0x4f3a4f0 the resume calls both use RSP+4144.
Restoring RBX from CFA-48 and R14 from CFA-24 participates in the
six-register check before proceeding to 0x5346eb3 or 0x22c08ad.
The vector frame resumes from 0x5b89ce8 at RSP+176 into an
unprotected range at 0x5346e16. The outer and inline frames recover
the original caller using RSP+144 and RSP+304 respectively.

Test results: two identical runs. Twelve paths across predicate,
reserve and sort interruptions restore all six nonvolatile registers,
stack pointer and return address, with scratch released first above
512 keys. Changing the last CFA offset or redirecting the RBX rule
fails for each of four frames. A ninth mutant demonstrates a blind
spot of value-only checks. At 513 keys CFA-56 happened to contain
the same word as CFA-48 in the sort frame. Only provenance rejected it.

## Limits

Conditional stack semantics with key-unwind allocation contracts,
synthetic split rows and modeled resume entry. No captured execution,
personality implementation, Rust comparison, masks, new window or
gate. Next test whether a linker reproduces the inline FDE extent.
