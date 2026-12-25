# RE-012 #11361 · userRateLimit through both request futures

Component info-api and hl-node, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static observation of the first ready path, with synthetic storage.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and Capstone 5.0.7

```sh
p=research/work-items/RE-012-i11361-user-rate-limit-fields/future-roundtrip
python3 "$p/replay.py" | diff -u "$p/trace.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [trace.log](trace.log) records six ELF VA FDE ranges, five
RELA addends and each instruction on the 214-step path in order. The
repository x86_115 interpreter reads the digest-checked file as data.
No native execution. All three pairs pass including zero and all bits set.

Proof of change: the [parent analysis](../README.md) inferred the
32-byte join from layout. The [dispatch inventory](../../RE-001-i11361-w20-info-request-evidence/table.md)
established tag selection. Here a distinct byte per position checks both
directions across the actual nested indirect calls.

* Start inside dispatcher 0x29738e0 at request 21 entry 0x2976385.
  RBX points to the request, R14 to output and RDI to a synthetic handle.
  Request +8..+27 inclusive passes through constructor 0x297c880 into
  outer +0x28 and then inner +0x18. Both poll slots at vtable +24 resolve
  through relative relocations, first 0x297d690 then 0x2978dd0.
* Inner poll dereferences the handle. With byte +0x160 of the pointee
  zero, wrapper 0x29b39f0 calls 0x2a3bf20 at 0x29b3a6a. Its capture
  contains pointee +16 and all 20 input bytes at capture +16.
* The synthetic closure output at inner RSP+0x48 travels via both poll
  results at +8. Both return zero discriminants and set completion bytes
  to one. Dispatcher 0x2974ad6 splits the result 8/16/8 around cleanup.
  The first word survives AND and low-byte reinsertion at 0x2975bf2.
  Stores 0x2975c0c through 0x2975c19 write tag 24 and those 32 bytes.
  Stop before unrelated union storage at 0x2975c1f.

Runtime logs: the final lines of trace.log retain four rejected in-memory
mutations (user tail offset, duplicated reply half, wrong tag and deleted
second byte). An initially attempted negative at 0x2974b0a preserves an
extra low bit already restored by OR. It passes as a redundancy control.

## Implementation and comparison

This supports forwarding the same user from src/hl-node/src/http_server.rs
to Engine::user_rate_limit_json and the field order in user_rate_limit.rs
for serializer index 22 (tag minus two per the inventory). No Rust changes,
compiler comparisons, masks or window registrations. Allocation returns
synthetic buffers. Drop, deallocation and dispatcher release are event
hooks. The closure checks input and injects output, so this does not test
budget computation, actual state availability or JSON serialization.

## Results and limitations

One ready path only. No gate requested. Pending, unwind, profiling and
other request types remain open. Next replace the closure hook with a
bounded trace of the state reader call and unsigned volume conversion.
