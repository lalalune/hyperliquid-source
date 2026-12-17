# RE-011 · #3922 · Expensive-call limiter construction and refresh

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d2eb4277b55013922d4213518d1c0632d6b0b05a`. Can independently
compiled Rust reproduce pool ownership, count clipping, replacement and
timeout selection at both entry points?

## Evidence

- Change types: non-ui
- Proof of change: Two previously absent complete FDEs qualify after relocation masking. Registered evm-rpc coverage increases from 22 windows (12,804 bytes) to 24 (14,404 bytes). The closure packet's 48 distinct location-referencing FDEs now intersect 12 registered windows. 36 (132,284 bytes) remain outside. Location references give only a partial inventory.
- Runtime logs: [Offline comparison and component tests](offline.log), [body hashes, FDEs, raw differences, relocation offsets and target references](records.json). No execution of the target or comparison binary.
- Test results: Rebuild and compare with the commands below from the repository root. All 20 crate tests passed. For both functions the verifier rejects an opcode flip, a missing relocation and a truncated object body.
- Repository scope: The 14 focused evm-rpc Python tests passed. The broader license audit failed on existing governance-codec include_str! uses (see log). No full-suite pass claimed.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-2
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x175ceb0 --stop-address=0x175d4f2 artifacts/node/115/hl-node
```

## Observed in #115

ELF VAs with exclusive ends. The verifier checks the call instructions, GOT
RELATIVE addends, unwind extents, source locations and direct calls.

| Caller | Slot | FDE | Bytes | Raw equal | Equal outside masks |
| --- | --- | --- | ---: | ---: | ---: |
| 0x2e37647 | 0x64e22a8 | 0x175ceb0..0x175d24e | 926 | 790 | 790 / 790 |
| 0x2a3549a | 0x64e22b0 | 0x175d250..0x175d4f2 | 674 | 578 | 578 / 578 |

The constructor uses a lazy global through 0x64e0918, a String at +24,
an empty string descriptor at 0x453aa0 and `evm_rpc_config` at 0x640f800.
The format at 0x43ec01 inserts the directory and JSON extension. The path
and a zero byte go to 0x16e5710 with expensive_call_limiter.rs line 46.
The returned 104-byte tracker is read twice, including the error check at
+80 each time. The two counts at +24 and +40 are clipped to 2^61−1.
Each 56-byte allocation starts with two ones, clears 25 bytes at +16 and
stores twice the clipped count at +48. The assembled 136 bytes pass to
0x16eeaa0 with line 53. The first pointer is released on unwind while
initializing the second slot.

The second FDE passes line 107 to 0x16e5ba0. A zero result skips both
count comparisons. Otherwise the clipped counts are compared with +112
and +128. On inequality the old reference is decremented and a new pair
is installed. The selector scales by 16 to choose the pointer at +104 or
+120, increments its count, checks the error again, and returns it with
the f64 at +32 or +48. Both FDEs have two sites for the same tracker
error format at 0x443c67, with base/src/file_mod_time_tracker.rs line 62.

## Interpretation and limits

`src/evm-rpc/src/permit_pools.rs` reconstructs the two paths with injected
tracking, pool construction and locking. The tests exercise retained
references across replacement, equal clipped counts, zero capacity, timeout
changes, a false reload and separate configuration accesses. The existing
synchronous counter model remains separate. The ABI harness models helper
boundaries and data layouts. Its tracker, logger, lazy root, semaphore and
mutex stand-ins do not recover those dependencies or perform file IO.

Rustc 1.95.0, edition 2021, -O, overflow checks, one codegen unit, ThinLTO
and save-temps. An earlier selector using two array indices produced 680
bytes. Matching the timeout by selector avoids a redundant shift. An
earlier constructor also had 926 bytes but clipped the first count after
allocation. Retaining its count separately reproduced the earlier comparison.
`bodies.bin` contains only the rebuilt object sections. The two matches
are normalized only (zero raw-equal bodies, zero unmatched of two). Masks
cover exactly 34 and 24 four-byte PC32, PLT32 or GOTPCREL displacements
with addend −4. No relaxation masks. Linked destinations, allocator
identity, helper logic, exception metadata, runtime behavior and whole
component identity remain open. Next trace the timed acquisition poll
at 0x2a04070. No milestone changes.
