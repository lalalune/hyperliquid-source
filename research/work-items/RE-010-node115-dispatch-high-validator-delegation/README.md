# RE-010 · Timed validator registration delegation at 0x55fbb50

Action-dispatch #3924. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `694c076891`. Addresses are linked ELF VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: The timed arm-17 handler at 0x560fa10 checks the quantity
at request +0x58 against u64::MAX / 20 and skips delegation on zero.
It passes the same address twice at 0x560fec1 and 0x560fec4 before
calling 0x55fbb50 at 0x560fec7. This packet compares the complete 285-byte callee.
Commit 166a594cb0 registered the exchange copy as node115-xcopy-55fbb50
during this comparison. The new link independently verifies this timed
call and its two operands. No additional bytes are registered. The [clock investigation](../RE-008-node115-profile-clock-deadline-execution/)
identified the submission edge. The recording path instead calls 0x55f4020.

The callee materializes error 0x10a before checking whether the low
32 bits at state +0x80 equal one. On rejection it returns that error.
Otherwise it drops the unused error at 0x55fbb8a, then passes state
+0xd88 and an 80-byte stack request through slot 0x64e7e70 at 0x55fbbf5.
A returned word of 0x1a2 is propagated alone. All 112 bytes of an error
are copied back.

| Request offset | Observed input |
| --- | --- |
| 0, 8 | 64-bit constants 2 and 0 |
| 0x10 | Quantity from r8 |
| 0x18 | 12 bytes at state +0x60 |
| 0x24, 0x38 | 20 bytes each from rdx and rcx |
| 0x4c | Mode byte at state +0xb9a |

[main.rs](main.rs) models the state check with Option and eager ok_or.
[ext.rs](ext.rs) asserts the request offsets. These are layout witnesses,
including the alignment of the time and address fields. The exact source
types and purpose of the optional value remain unknown.

Test results: Two fresh rustc links have equal ELF hashes. The 285-byte
symbol has 279 raw-equal bytes and all 277 bytes outside the two fields
match. Taking the function address in the harness retains a three-byte
return-pointer move and produces 288 bytes. This negative body is
preserved in [records.json](records.json). All 285 individual low-bit
changes fail comparison, including changes inside either field.

Runtime logs: [Offline replay](offline.log), [unmodified link output](rebuilt.hex)
and [raw records](records.json) retain the masks, symbols, compiler commands
and hashes. No capture, linked probe or chain operation ran.

## Branch checks and scope

The timed token-delegation routine at 0x55f3d50 provides independent
calls at 0x55f3d8a and 0x55f3e7c to the same destructor and submission slot.
The verifier checks both against the selected FDE.

* +59 is E8 rel32 to the error drop at 0x5630000. In the linked ELF the
  R_X86_64_PLT32 section symbol plus addend plus four must equal both
  the decoded destination and the LocalError Drop symbol.
* +167 is FF 15 through a RIP-relative GOT slot. The rebuilt
  R_X86_64_GOTPCREL names ext::submit with addend -4. Both slots must
  have R_X86_64_RELATIVE records resolving to the Rust submission symbol
  and the independently identified target entry 0x3c34fd0 respectively.

The target lacks .rela.text, so only its instruction kinds and dynamic
relocations survive. No operand is placed. The two ABI hooks are opaque
and earn no credit. The enclosing registration handler, recording path,
downstream state effects and unwind closure remain open. No gate change.

## Reproduce from repository root

Use Python 3.12, pyelftools 0.33, GNU readelf 2.42 and Linux x86-64
rustc 1.95.0 (59807616e). The probe uses only the sysroot. The separate
rlib preserves the external call and --no-relax retains its GOT form.
The [spot release verifier](../RE-010-node115-dispatch-high-spot-send-drop/verify.py)
supplies shared ELF reads, branch decoding and GOT checks.

```sh
python3 research/work-items/RE-010-node115-dispatch-high-validator-delegation/verify.py
python3 -m unittest tests/test_action_dispatch_high_validator_delegation_115.py
```

Next compare the general delegation routine's mode selection against
the specialized request above.
