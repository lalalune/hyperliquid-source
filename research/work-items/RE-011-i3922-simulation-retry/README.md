# RE-011 #3922 · Simulation retry and result cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline analysis and independent MIT Rust. No node, chain, RPC or probe execution.
No acceptance gate changes.

## Evidence

[retry.rs](retry.rs) models the retry performed inside the estimate worker.
It uses the published REVM 41 transaction, halt reasons, result and account types.
The estimate worker and retry call two shared cleanup functions. Both full
functions match node #115 outside the 16 compiler relocation fields. The
existing registrations are `node115-i3929-hse2-29ec970` and
`node115-i3929-hse-29f0d70`. This packet adds no windows. Its new evidence is
the caller-specific mapping, table and comparison of the 22 references in
the retry body.

| Start | Compiler role | Bytes | Raw equal | Relocation fields | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x29ec970 | Account drop | 222 | 182 | 10 | 5 |
| 0x29f0d70 | Vec of Alloy logs drop | 239 | 215 | 6 | 4 |

All 397 non-relocation bytes agree. Both CFA programs, CIEs, personalities
and LSDA data agree. Four prior windows for the log, state map, storage map
and optional boxed account info also agree in this build. They corroborate
the local bindings. Their role in cleanup was previously studied in
[the call result](../RE-011-i3922-call-result/README.md) and
[simulation context](../RE-011-i3922-simulation-context/README.md) packets.

[Offline log](offline.log), [records](records.json) and the
[unplaced bodies](bodies.bin) include the mismatching retry model.
[verify.py](verify.py) verifies the slot
addresses, local symbol references, call sites and complete FDEs.

## Observations

* `0x2a07040` calls `0x2a05ac0` at `0x2a07eba` and `0x2a0807a`. Both the worker
  and this callee call the account and log-vector destructors directly.
* At `0x2a05ade`, the callee saves the transaction field at +0xd8 and replaces it
  with the third register argument. It calls `0x2962aa0` at `0x2a05af7`. The error
  branch forwards a 96-byte payload. The other path copies a 160-byte value.
* The success path stores outer tag 15, inner tag 17 and the saved gas limit.
  Revert stores tag 22, retaining nonempty output and dropping an empty buffer
  through the method at +0x20. The halt path maps discriminant 11 to tag 2
  and retains other non-gas reasons under tag 23.
* Both `0x2a05c26` and `0x2a08389` reference the same six 64-bit values at `0x603028`.
  The probe uses an exhaustive Rust match. Its compiler switch table matches all 48 bytes.

| REVM OutOfGasError | Basic | MemoryLimit | Memory | Precompile | InvalidOperand | ReentrancySentry |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Inner tag | 17 | 19 | 18 | 20 | 21 | 17 |

## Interpretation and limits

The saved limit, successful retry converted to the basic out-of-gas error and
shared table support a diagnostic retry with a different allowance.
The mapping of discriminant 11 to NonceOverflow follows REVM 41. The observed
gas word on this path may be unused. Unrelated error variants and the two borrowed
arguments at the opaque call boundary are layout models. No handler implementation
is supplied or linked here.

The retry body remains open. The candidate is 1,137 bytes versus 1,174. It has
the same 22 code and data references, with the first log-loop deallocator load
before the execution cleanup in the probe. Stack layout, dispatch, register
allocation and branches differ. The execution-result drop in this build is
862 bytes versus 797. These mismatches carry no credit.

The system-allocator control emits 221-byte and 242-byte drop functions
and preserves the six gas tags.
Exchanging the memory and memory-limit tags changes the table to
`17 18 19 20 21 17` and leaves both drop bodies intact. The checker rejects a
misdirected account cleanup, opcode and LSDA mutations, shortened
frames, omitted relocation operands and redirects inside masked operands.

## Reproduce

Use the locked dependency cache and requirements described in the
[simulation transaction packet](../RE-011-i3922-simulation-transaction/README.md).
Run from the repository root. The rebuild uses two distinct model directories
and two independent control compilations.

```sh
d=research/work-items/RE-011-i3922-simulation-retry
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --rebuild
python3 -B -m unittest tests.test_i3922_simulation_retry_115
```
