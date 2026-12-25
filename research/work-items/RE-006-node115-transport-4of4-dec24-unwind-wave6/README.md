# RE-006 #3911 · Unwind records of the last seven transport windows

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

The [identity ledger](../RE-006-node115-transport-4of4-dec24-identity-ledger/README.md) had seven of the 245 registered
transport functions without an equal unwind record. Can they be built with the record of #115?

## Result

All seven are equal ([records.json](records.json), [results.tsv](results.tsv)): 5599 code bytes, 580 FDE bytes and 311
exception table bytes. The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py). With them every registered transport function
has an equal record.

| Harness | Sources | Windows |
| --- | --- | --- |
| `report-writers` | RE-012-node115-report-lines, its isolated build | `0x476f4a0 0x476f710 0x476f920 0x2d4e520` |
| `local-semaphore` | [harness/local-semaphore](harness/local-semaphore/src/lib.rs), new | `0x476fb90` |
| `rate-buckets` | RE-012-i3911-rate-buckets-new-4784130 | `0x4784130` |
| `tracker-load` | RE-012-i3911-rate-buckets-tracker-load-477dea0 | `0x477dea0` |

`0x2d4e520` is registered as a copy of `0x476f710` with other callees; the harness builds the function it copies.

## What decided the report writers

A build of today's `src/net-utils` gives 620, 521 and 620 bytes. The second size is that of #115 by accident; the code
differs. Three properties of the build are needed:

- **The return slot.** #115 ends with `mov rax, rbx`, the address of the returned time. Callers ignore it, so a private
  function loses it. The writers have their address taken here, as in the source packet.
- **A private file opener.** #115 calls `Liner::writer` and the frame function directly. With the ordinary crates both
  are called through the GOT, one byte longer each.
- **The place of `Liner::flush`.** #115 passes the `io::Error` to its destructor by reference. `Liner::flush` has got an
  `#[inline]` in `src/node115-base` since the source packet was written. That compiles it in the unit of its caller, away
  from the code that takes the address of the destructor, and the error is passed by value (518 bytes, the state noted in
  [wave 5](../RE-006-node115-transport-4of4-dec24-unwind-wave5/README.md)). The harness removes the hint in its scratch
  copy; `src/` is unchanged. Other functions may need the hint, so this is not a finding against it.

`local-semaphore` cuts `local_semaphore()` out of `src/net-utils/src/ip_semaphore.rs`. #115 has the B-tree insertion
inline and the ring insertion as a call. That needs two codegen units and a second caller of the ring insertion only: the
whole module gives 454 bytes with 3 to 5 units, and one root without the second caller 997.

These settings reproduce the records. They do not show the original crates, units or names.

## Open

Relocation placement, callees and data are separate questions. The records are compared per function; the order of the
records in `.eh_frame` is not part of this packet.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave6
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 4 harnesses twice, a few minutes
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave6_115.py

[offline.log](offline.log) is the output of the second command.
