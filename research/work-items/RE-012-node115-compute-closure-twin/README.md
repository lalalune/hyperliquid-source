# RE-012 · Issue #3911 · second copy of the IpSemaphore compute-observer closure (0x5ab2500, 0x5a35410)

- **Component:** transport (net_utils/src/ip_semaphore/profile.rs, Profile::compute)
- **Target:** node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

## Result

| node FDE | twin of | bytes | raw-equal | relocation fields | result |
| --- | --- | ---: | ---: | ---: | --- |
| 0x5ab2500..0x5ab25ef | 0x4771660 closure body | 239 | 206 | 10 | relocation-qualified |
| 0x5a35410..0x5a35473 | 0x476fee0 call_once vtable shim | 99 | 87 | 4 | relocation-qualified |

The compared bytes and relocation masks are records 1 and 2 of
research/work-items/RE-012-node115-ip-semaphore-constructor (rebuilt.hex offsets 1402 and 1641). They are
a build of committed source, and their relocations come from its object files. No node operand is
written into them.

## Referents (check.py decodes both node copies)

- Every relocation of the twin binds to the same referent as the canonical copy, with two exceptions.
  - The template profiled_mutex/{}/compute/{} at 0x44c834, the 1.0 constant at 0x4592b0, format_inner,
    the observer constructor 0x1548bb0 (GOT 0x64e1020), sdallocx and _Unwind_Resume are all equal.
  - The String Display pointer is 0x476f480 in the canonical and 0x59dbfb0 in the twin. Both are
    20-byte bodies with equal bytes up to the jump, and both tail-jump through one GOT slot (0x64df720).
    They are two local copies of one std function (both already registered as rust-alloc dependency windows).
  - The shim calls its own body: 0x476fee0 calls 0x4771660 and 0x5a35410 calls 0x5ab2500.
- The LSDA call-site tables equal the canonical ones.

## Inference

Profile::compute is inline(always), so the closure is generated in each crate or codegen unit that builds
a per-IP semaphore. The second copy sits with TCP client code (0x5ab....). Which semaphore it belongs to is
not established.

## Reproduce

    python3 -B research/work-items/RE-012-node115-compute-closure-twin/check.py
    python3 -B -m unittest tests/test_transport_compute_closure_twin_115.py
    (cd research/work-items/RE-012-node115-compute-closure-twin && sha256sum -c MANIFEST.sha256)

The node artifact was read statically. No gate changes.
