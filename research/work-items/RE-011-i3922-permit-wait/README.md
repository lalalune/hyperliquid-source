# RE-011 · #3922 · Timed permit acquisition

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. The question is whether one Rust poll can
reproduce permit selection, waiting, error conversion and cancellation.

## Evidence

- Change types: non-ui
- Proof of change: One previously unregistered .eh_frame FDE at ELF VA
  `0x2a04070..0x2a0465c` (exclusive end). Of 1,516 bytes, 1,348 are raw
  equal. All 168 differences lie within 43 compiler relocation fields.
  The full 128-byte LSDA at 0x24e62c agrees with the compiler object.
- Runtime logs: [Offline replay](offline.log) and [raw difference positions,
  references, table entries and LSDA](records.json). Only Rust tests ran.
- Test results: Two harness tests exercise both pools, permit release, a
  closed pool, pending cancellation and timer expiry. The controls include
  changing a label without changing a single byte of compiler text.

## Binary observations

The direct calls at 0x2a227a5, 0x2a2a2dd and 0x2a2d528 come from the gas
estimate, call and logs polls. The selector byte moves from +0x1f3 to +0x1f0.
At 0x2a04121 the scope at 0x29cc120 receives a field at +0x90, three
references, zero and a caller Location. The pointer and double come back
in RAX and XMM0. The poll saves the double at +0x1e0. See the [selection
packet](../RE-011-i3922-permit-selection/README.md) for the separate
callback comparison and [permit routing](../RE-011-evm-permit-routing-115/README.md)
for the inner poll and cancellation edges.

The timer constructor at 0x2a0431a receives a duration via 0x64e0f70,
and two 200-byte copies precede the poll at 0x2a04366. Inner tag 2
suspends with 0x29. Tag 1 takes the formatted diagnostic path via
0x2a02770. The other ready path samples time again before testing the
permit pointer. Both timeout and null pointer yield 0x26. The non-null
path returns 0x28 and the saved double. State bytes at +0x1f2, +0x1d8
and +0x1d2 dispatch via 0x601224, 0x601234 and 0x601244.

## Rust interpretation and limits

The harness models a timed acquire_owned with a nested Result. Converting
both errors to None and then mapping absence to Busy reproduces the
registers on the ready path. The equivalent let-else control exchanges
the pointer and count registers. The timeout wrapper takes the future,
seconds and label in that order. Moving the start instant into the elapsed
calculation preserves the loads before the second clock call. The extra
timing inputs survive suspension. Their logging semantics remain unknown.

The scoped helper is an unwind-capable model with caller tracking. Its
Mutex, the pool layout, duration conversion and out-of-line diagnostic
are stand-ins. Only the poll is compared. The helper bodies, unusual time
values, queue scheduling, error payloads, complete handlers and component
identity remain open. No source spelling or full build configuration is
claimed. The diagnostic model adapts the MIT [archive join error probe](../RE-009-node115-archive-join-error/probe.rs).
The verifier adapts [store-range](../RE-011-i3922-store-range/verify.py)
at 0e02423b09.

Only four-byte PC32, PLT32 and GOTPCREL fields are excluded. The object
addends are −4 except for the second and third table references, 12 and
28. All 29 symbols and destination bases map one to one. The verifier
resolves all twelve state entries relative to the poll, five file/line/column
records with their path bytes, the scope filename, the 29-byte permit
label and the 19-byte format. Source spacing and path remapping reproduce
the observed coordinates. No linked operands are used to build the probe.

## Replay

From the repository root with Python 3, pyelftools 0.33, Rust 1.95.0 and
cached dependencies. The release build uses opt-level 3, ThinLTO, 16
codegen units, overflow checks and save-temps. Tokio 1.53.1 uses time,
sync and rt-multi-thread.

```sh
p=research/work-items/RE-011-i3922-permit-wait
CARGO_TARGET_DIR="$PWD/work/b/testbuild" cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a04070 --stop-address=0x2a0465c artifacts/node/115/hl-node
```
