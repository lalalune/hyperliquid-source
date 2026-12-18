# RE-009 #3923 · Action status cleanup at 0x5b1b250

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the status destruction shared by both batch workers and their queued
jobs be reproduced including the switch tables and three I/O handoffs?
Static only. Baseline 6fbce5931b. One new window for the node error
enum, allocated to ABCI on the same basis as the output vector
at 0x5b16ef0 and the Info API error envelope at 0x29ec3c0. Other
components may share the type. No acceptance gate change.

## Evidence

ELF virtual addresses and half-open ranges. [census.json](census.json)
has all fields, observed reference bases, raw table bytes, FDEs,
CFI and exception records. [offline.log](offline.log) lists 14 direct
calls to the outer routine in six selected callers. The jobs at
0x565d890 and 0x56608b0 each have normal and exceptional calls.
The two 2552-byte workers at 0x5b3c230 and 0x5b35f80 call it three
times each. Output cleanup 0x5b16ef0 and drain cleanup 0x5b54f40
call it twice each.

| Role | FDE | Raw | Outside fields | Fields |
|---|---|---:|---:|---:|
| Outer | 0x5b1b250..0x5b1b438 | 453/488 | 440/440 | 12 |
| Inner | 0x5b20920..0x5b20aa4 | 365/388 | 356/356 | 8 |
| I/O | 0x5b1c0b0..0x5b1c17e | 191/206 | 186/186 | 5 |
| Nested | 0x5b25820..0x5b25902 | 214/226 | 210/210 | 4 |

Only the outer function is new. The other three have existing entries.
The u16 switch uses tables at 0x93d3b0 (156 entries from 0x3d)
and 0x93d620 (26 from 0xf0). Tag 0xc0 selects a byte at +8 and
a seven-entry table at 0x93d688. Tag 0x160 passes +16 to Inner
which uses 36 entries at 0x93da00. Direct transfers at 0x5b1b385,
0x5b1b3d8 and 0x5b1b40b use the same I/O helper. The third call
has a landing pad that frees 40 bytes before unwinding. See also
the earlier [independent table decode](../RE-009-node115-abci-group-identity/workers.py).

## Model and controls

[main.rs](main.rs) reuses the MIT [RE-005 error model](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
and [RE-012 locked build and ELF reader](../RE-012-info-error-cleanup-115/).
The non-owning E0 filler expands from 11 to 13 words and Error is
16-aligned. A compile-time check requires the observed 112-byte
optional status. This does not identify E0. Original variant names,
non-owning payloads and exact crate boundaries are unknown.

Keeping the address of the I/O destructor as a fourth root gives
a 209-byte helper. The outer body remains 488 bytes but differs
at five non-field offsets 299, 300, 382, 383 and 440. With just the
three enum roots the helper takes the payload word directly and all
three transfers match. This is consistent with argument promotion.
Only 0x5b1b250 qualifies among all 488-byte target FDEs.

Two builds reproduce the [unplaced outer symbol](bodies.bin) and
report. Mask only four-byte PC32, PLT32 and GOTPCREL object fields.
With observed bases and S + A − P, all four text extents agree.
Check all 225 rodata PC32 references in the reverse direction,
including the table-specific anchor and instruction boundaries.
The replay rejects a one-byte section shift, each reference shifted
by one and single-bit changes at every placed byte in text and tables.
The allocator slot 0x64df4a0 resolves to 0x635de30. The unwind PLT
0x63f0a50 uses the _Unwind_Resume slot 0x64ee178.

CIE and LSDA agree after personality binding to 0x5cad7b0.
Only Nested has four extra reference DW_CFA_nop bytes. Dynamic
vtables, allocator and unwinder implementations, integrated linking
and full component identity remain open. Next compare the consumer
of these rows inside 0x5b3c230 and 0x5b35f80.

## Replay

From the repository root on Linux x86-64, Python 3.12 with Capstone
and pyelftools. Rust 1.95.0 (LLVM 22.1.2), edition 2021, release,
checked overflow, ThinLTO, 16 CGUs and four build jobs. Use fresh
output directories with the locked dependencies cached. The script
copies the existing manifest and lock into work and runs cargo
+1.95.0 rustc --offline --locked --release -j 4 with saved objects.
Neither input nor compiled ELF runs.

```sh
d=research/work-items/RE-009-abci-status-drop
rustfmt +1.95.0 --edition 2021 --check "$d/main.rs"
for root in work/status28a work/status28b; do
  taskset -c 0-3 python3 -Bu "$d/verify.py" "$root" >"$root.log"
  cmp "$d/offline.log" "$root.log"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5b1b250 --stop-address=0x5b1b438 artifacts/node/115/hl-node
```

On a base without this window, register once via
`bash "$d/register.sh"`, stage the packet and run `make catalogue`.
