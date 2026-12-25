# RE-005 #3917 withdrawal mode initialization after callback failure

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0a2fc38cce70a44fc0ba14368da265b9db6f3d9f. Static only.

## Reproduce

From root, versions and Rust archive/member hashes in trace.log:

```sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-once-poison
python3 "$q/replay.py" | diff - "$q/trace.log"
```

## Evidence

Change types: non-ui

Test results: Two identical offline replays using the installed Rust 1.95.0
standard library object (no recompilation). All six corruptions rejected.

Proof of change: Earlier withdrawal-once-dispatch stopped at the callback.
The withdrawal-unwind-map found no local pad for the call. Here the
callee's actual LSDA at ELF VA 0x3ff368 links its callback range
[+0xe8,+0xf7) to +0x1ec, action zero. The FDE at 0x13ccad4 supplies the
PC-relative table pointer and [0x5c87d50,0x5c87f6c) extent.
At 0x5c87e44 the indirect call falls inside that interval. Its unwind
edge at 0x5c87f3c saves the exception and exchanges 2 into the state
word at 0x64f01d8. Old bit 2 (mask 0x4) requests a private wake of up to
INT_MAX waiters before _Unwind_Resume. Normal return exchanges the local
word initialized to zero, with the same wake condition.

The wrapper passes ESI=1 at 0x44d8558. Consequently the forced path
tests low bits 2 or 3 at 0x5c87da7 and attempts to claim state 1 while
preserving mask 4. After successful compare-exchange the previous 2
sets the callback flag at rbp-60. On a subsequent poisoned attempt with
a present cell the +32 callback tests that byte at 0x155fd97 and jumps
to 0x155fdc8 (slot 0x64dffd0 to 0x5c9d1a0), skipping the initializer
call at 0x155fda2. The generic poisoned diagnostic at 0x949565 belongs
to the non-forced switch. Its object extent is 42 bytes, correcting
the initial assumption that immediate 0x55 was a plain byte count.

Runtime logs: trace.log includes both bodies, all placements and target
dynamic links. Raw text 509/540, switch 1/16. Applying S+A-P with
the recorded GOT, PLT and local placements for ten text and four
switch relocations gives 540/540 and 16/16 without masks. Diagnostic
42/42 and exception table 24/24 raw including alignment. Force, callback
slot, switch, wake, poison and landing mutations fail.

## Limits

Existing RE-002-node115-std-table-link and RE-001 dispatch and literal
registrations cover the dependency text and rodata. No duplicate registration
or gate proposed. Addresses are supplied, external implementations and
scheduler behavior untested. Next resolve the initializer's successful
return fields at 0x1568de0 against the withdrawal mode consumer.
