# RE-010 #3914 paired dispatch from the six context joins

Linux x86-64 l1-shared node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 440ee96ffbb1aede7507657cac83669ffecafd4c.

## Reproduce

From the repository root run
`bash research/work-items/RE-010-node115-part-l1-shared-02-proof/paired-dispatch/replay.sh`.
The offline log records tool versions, input hashes, ELF VA instructions
and test outputs. No captured code executed. Prior selector and record
analysis is reused under its SysV, stack and ordinary return assumptions.

## Evidence

Change types: non-ui

Proof of change: The previous projection stopped at the join. The new
src/node115-event-context-id/dispatch.rs models the receiver, RCX buffer
and R8D on the downstream call. tests/dispatch_115.rs builds it with paired.rs.
ELF VA joins through inclusive CALL instructions and destinations follow.

| Join | CALL | Destination |
|---|---|---|
|23e94ad|23e9520|22f09c0|
|23eaf68|23eb023|276d4d0|
|58fb8dc|58fb94e|5b03040|
|58fd501|58fd5bc|5b02270|
|58ff1dc|58ff24e|5b03040|
|5900e01|5900ebc|5b02270|

Runtime logs: [offline.log](offline.log) includes raw bytes and FDE
checks. All six store presence at +0 then unconditionally copy two lanes
at +1 and +17. Bypass leaves the prior lane contents unspecified. R8D
zero extends the companion, R9D is zero. Inline RDI is state+128.
Indexed sites load a key at +0x110 through a stack pointer, compare
its quotient unsigned against state+0x7d0 or +0x1340 and branch away
on equality or above. Otherwise they add index times 1296 to the preceding
pointer, call 0x44e0810 with a temporary 0x156 and forward that receiver.

## Implementation and comparison

For multiplier M in the log, 10000 M = 2^75 + 432. The extra quotient
term for a u64 key is strictly less than 432/(2048*10000), below the
smallest 1/10000 gap to the next integer. Thus /10000 is exact and
the scaled index fits u64. Address addition wraps. OutsideTable represents
the branch only. Receiver and key are inferred names.

Test results: 15 tests per profile including 80 indexed cases using
the target wide multiply, 10 lane cases including the earlier m0_zero
vector, and 36/36 operand corruptions rejected. Baseline make verify
failed at verify_packets on src/node115-agent-erase-state/nonce.rs
digest mismatch outside this assignment.

## Results and limitations

6/6 dispatch blocks decoded, 4 distinct receiver entries. No compiled
byte comparison, normalization, registration or gate requested. The
model omits unrelated arguments, prior state snapshot, exceptional flow
and helper effects. Next establish the four receiver branches on R8D.
