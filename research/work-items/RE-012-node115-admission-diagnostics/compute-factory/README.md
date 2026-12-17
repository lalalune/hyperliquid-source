# RE-012 #3911 | What does the boxed IP lock name construct?

Network transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e33a436864fd130cb804c1f5247d37fadbecda7a. Static ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Four full comparisons and three resolved tables](results.json) extend the [scale flag census](../../RE-008-abci-step-observer-x50-115/README.md) with Rust call and ownership behavior.
- Test results: Two builds agree. Each rejects all 676 single-byte mutations, 28 field shifts and four cross-instance substitutions on proposed bodies.
- Runtime logs: [Static replay and pool tests](offline.log). Only new synthetic Rust code ran.

The three pool initializers reach 0x47710e0 via slot 0x64e7520.
After formatting the suffix at 0x43be6f and cloning for the lock,
the constructor formats profiled_mutex/{name}/acquire_all at 0x47712b4.
It calls 0x1548bb0 via 0x64e1020 with ESI zero and XMM0 1.0, writes
1 and 0.8 at offsets 0 and 8 and sets the scaling byte at +604.
The original String moves into a 24-byte allocation at 0x477135b.
Pool +120 holds its pointer. The LEA at 0x47714a3 supplies the table at
0x6496578 stored at pool +128. Two [consensus RPC constructors](../../RE-001-node115-rpc-location-copy-handoff/README.md)
at 0x5ab1ce0 and 0x5ab20d0 install tables 0x64baf18 and 0x64baf48
at +136. They share one implementation pair distinct from IP admission.

The [Rust projection](profile.rs) generates the same 48-byte table,
including 24/8 size and alignment and four absolute relocations.
Compare the file images before relocation and bind every slot using
the ELF RELATIVE records. The +32 and +40 entries borrow the capture,
consume the key, pass profiled_mutex/{name}/compute/{key} through the
same observer slot, set the secondary value to 0.5 and enable scaling.
The +24 shim moves the key to its stack, invokes that body and releases
the captured string's allocation on return or unwind. The environment
allocation itself remains the caller's responsibility. The tests
exercise all three pool literals through a recording observer, repeated
keys including empty and Unicode, and a final consuming trait call.
Key contents are synthetic. No evidence of invocation frequency.

## Reproduce

Use the two locked dependency directories from [registry release](../../RE-012-node115-ip-prune/registry-release/README.md#reproduce).
From repository root, Python 3.12, Capstone 5 and rustc 1.95.0.

```bash
p=research/work-items/RE-012-node115-admission-diagnostics/compute-factory
python3 -B "$p/replay.py" work/ia3911a work/ia3911b
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The replay checks complete STT_FUNCs with both inline thresholds 250.
It verifies compiler literals, the 1.0 constant, constructor-local
Display addresses and dynamic slots. Only signed S+A-P at zero
PC32, PLT32 and GOTPCREL fields. No masks. Each row has one hit
among all equal-size FDEs for its bindings. Proposed transport
registrations in [placed.hex](placed.hex) use decoded byte offsets.

| VA | Role | Ownership | Offset | Raw | Placed |
|---|---|---|---:|---:|---:|
| 0x4771660 | IP compute | first-party | 0 | 199 | 239/239 |
| 0x476fee0 | IP call once | rust-core | 239 | 85 | 99/99 |
| 0x5ab2500 | RPC compute | first-party | 338 | 206 | 239/239 |
| 0x5a35410 | RPC call once | rust-core | 577 | 87 | 99/99 |

The local 20-byte Display adapter uses a different register order
from both registered targets. Keep both negatives and bind the
registered helpers at 0x476f480 and 0x59dbfb0. Neither those adapters
nor the two already registered drop functions receive new credit.
The observer payload is opaque. Option and mode types are projections.
The observer constructor, formatting internals, unwinding tables and
parent extents are outside the match. No full gate requested.
Next integrate the acquisition observer and factory with the registry
and lock to retest the 902/1402 IP semaphore constructor.
