# RE-001 #3906: reload of the firewall_ips file 0x2c7e9d0 and 0x57d27d0 (1,207 B each)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Windows: `0x2c7e9d0..0x2c7ee87` and its copy in another unit `0x57d27d0..0x57d2c87`, complete `.eh_frame` FDEs. Component: foundation.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, v0 mangling, ThinLTO; 10 codegen units for the program
  and the cargo default (16) for `base`. All crates are in this packet or in `src/*/vendor`.

## Question

[RE-001-node115-foundation-tracker-load-paths](../RE-001-node115-foundation-tracker-load-paths/README.md) reached 1,176 bytes. #115 keeps
the ring capacity of the old value in a register while it frees the rows; the candidate read it again from the tracker. Why?

## Result

| Window | Bytes | Raw equal | Relocation fields | Other differences |
|---|---:|---:|---:|---:|
| `0x2c7e9d0` | 1207/1207 | 1099 | 27 (108 B) | 0 |
| `0x57d27d0` | 1207/1207 | 1120 | 27 (108 B) | 0 |

Both windows are one compiled body. They differ in the unit-local callees: the file reader (`0x26a3cb0`, `0x50dc3d0`), the tree walk
(`0x244c5a0`, `0x51e3a10`) and two formatting functions. The 21 extra raw-equal bytes in the second window are inside relocation
fields and carry no meaning. The body is unlinked; the destination of every field was read from #115 and is not placed. Text operands are
compared; the fields marked `unchecked_data` in `records.json` (function addresses, the arguments cell and its once state) are only read.

## Finding

The answer is the reload gate, not the value. The candidate had a stand-in for the gate (`0x154ce40`) marked `inline(never)`. Here it has
the statements of `FlushGate::tick` from `src/node115-base/src/cadence.rs` without that mark. It is still called out of line, but
ThinLTO can see what it does with its arguments, and the caller then keeps the old capacity in a register. With the mark put back
(`neg_opaque_tick`) the build gives the 1,176 bytes of the earlier candidate.

Four more reload and load functions of the same build are equal to their windows, which other packets registered:
`0x2c7f100`, `0x57d2f80`, `0x57d3500` and `0x57d37c0`.

## Not established

The value type is a layout stand-in: a ring of 40-byte rows with one string, or a tree. Names are inferred. No gate changes.

## Registry

The two rows of `research/byte-windows/foundation-tracker-reload-candidate.json` keep their ids and now use this rebuild.

## Reproduce

    p=research/work-items/RE-001-node115-foundation-tracker-reload-ring
    python3 -B $p/verify.py --self-test --rebuild        (about a minute, about 100 MB in the temporary folder)
    python3 -B tools/run_tests.py --only tests/test_foundation_tracker_reload_ring_115.py

`--self-test` rejects 8 one-bit changes per window and one shifted relocation, and checks the direct call destinations. `--rebuild` makes
two builds, each under an empty `CARGO_HOME`, and requires identical output and a failing source control. `offline.log` is one run.
The harness is that of the earlier packet with the gate and the allocator boundary replaced.
