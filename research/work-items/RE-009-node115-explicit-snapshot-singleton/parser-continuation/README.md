# RE-009 #3910 storage | Explicit snapshot parser continuation

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base fce9f91c7e1c2e364a0d7f9bfc61334400cebed1. Independent MIT Rust,
src/node115-snapshot-selectors/lib.rs and existing Cargo.lock.

## Reproduce

From repository root on Linux x86-64 with Python, Capstone 5.0.7 and rustc
1.95.0 run

    p=research/work-items/RE-009-node115-explicit-snapshot-singleton
    python3 $p/parser-continuation/verify.py
    python3 $p/wrapper-admission/replay.py
    sha256sum src/node115-snapshot-selectors/lib.rs
    cargo test --locked --offline --manifest-path src/node115-snapshot-selectors/Cargo.toml
    cargo test --release --locked --offline --manifest-path src/node115-snapshot-selectors/Cargo.toml

offline-log.txt records the first command and source digest. admission-replay.txt
records the prior projection on the combined code. Only independent Rust runs.
Both use the static comparison support in wrapper-admission/replay.py.

## Evidence

instructions.txt records ELF VAs, bytes and operands. RE-001 snapshot selection
checks seven complete FDEs and body hashes before focused decoding. The callers
0x273bb10 and 0x273bd20 route to workers at 0x22b6490, 0x22b6cd0, 0x22b7510
and 0x22b7d50. Relative to each worker, +0x4b2 calls the parser. At +0x4b7
the low 16 bits of the output at stack+0x110 select the continuation.

* For tags other than 418 the seven XMM moves at +0x618..+0x67f transfer
  the complete 112-byte region to stack+0x50. The +0x684 call to 0x2308120
  precedes the conditional release via 0x64df4a0. The limit arm has the
  opposite order and only 16 proven header bytes.
* On 418 the worker saves result[8..24] before requesting 16 bytes from
  slot 0x64df480. Null branches to +0x6d0 with arguments 8 and 16 to
  0x64df490 followed by UD2. The Rust outcome stops at that boundary.
* Success stores the saved pair, conditionally releases the original selector,
  sets both lengths to one and rejoins +0xd9. The calls at +0x156 and
  +0x169 receive the same context and pair in RSI/RDX/RCX. Workers 0/2 use
  0x2c6f0b0 then 0x2c6ecb0. Workers 1/3 use 0x2c6eed0 then 0x2c6edc0.

## Implementation and comparison

Previously dispatch stopped at the parser call or limit description.
advance_selector now drives supplied helper effects through both consumers or
exit. The fixture represents context by one effects instance, provides disjoint
pair storage and models ordinary helper returns. Unclosed exit routes are
tested conditionally on return. The test supplies synthetic parser outputs,
without claiming all tags or word triples are reachable from real requests.

The static oracle extracts the call edges, operand widths, tag, pair offset,
allocation arguments and seven copy relations from pinned code. Reviewed
branch ordering supplies the expected event sequence. All 3200 rows matched
unmasked stdout at opt 0 and 3 with repeatable library builds. Of these 1280
defer, 960 hit the limit, 864 take parser exit, 48 reach allocation failure
and 48 invoke both consumers. Six separate byte flips changed expected rows
as logged. The 2100 prior rows and both Cargo smoke profiles also passed.

No registry candidate or gate. Helper names and allocation roles are inferred.
No captured execution, dynamic target comparison, target codegen equality,
allocator implementation, unwind or full serialization claim. Next trace
how the second consumer result gates the first consumer's payload.
