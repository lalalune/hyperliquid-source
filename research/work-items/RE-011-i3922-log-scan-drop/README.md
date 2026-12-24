# RE-011 · #3922 · Cancellation of the eth_getLogs scan

This packet covers the inner future at `0x29e8830..0x29e8b71` in
`evm-rpc` for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which suspended operations and buffers must be released
when the caller drops a log scan. The [outer future](../RE-011-i3922-log-cancellation)
previously identified the call and left the nested implementation open.

## Evidence

- This is a non-UI change. [scan.rs](scan.rs) composes the recovered
  [permit wait](../RE-011-i3922-permit-wait) and
  [archive range](../RE-011-i3922-store-range) probes through [probe.py](probe.py).
  The scan's limits, chunk size and ownership order follow the
  [admission](../RE-011-i3922-get-logs-limits) and
  [scan](../RE-011-i3922-get-logs-scan) traces. The sources are MIT.
  No original application source or commit is known.
- [records.json](records.json) contains the full FDE comparison, references,
  raw differences, unwind records, input hashes and a same-length rejected build.
  [scan.bin](scan.bin) contains the unplaced Rust object body.
- [Offline log](offline.log) records two fresh compilations of the probe with
  one shared locked dependency build, the stride control and two Rust tests.
  Only the independent test program runs. The target is read as data.

Run from the repository root on Linux x86-64 with the locked dependencies cached.
The command without `--rebuild` rechecks the saved bodies, call sites,
bindings, comparison and input hashes without invoking Cargo.

```sh
d=research/work-items/RE-011-i3922-log-scan-drop
python3 -B "$d/verify_scan.py" --rebuild
python3 -B "$d/verify_scan.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Target observations

The LEA at `0x2d077f8` selects `0x64458a0`. The 1944-byte handler's table
pairs `0x29eab90` with `0x2a2cb70`. The first passes the subframe at
`+0x218` to `0x29e8830` at `0x29eabae`. The poll calls it at
`0x2a2d0f1` and `0x2a2f058`. Both callers also appear in the prior
[ownership investigation](../RE-015-node115-info-api-p01-owners).
The frame ends at the outer state byte at `+0x790`.

Offsets below are relative to the inner frame. The state at `+0x369`
corresponds to the handler poll's `+0x581`.

| State | Observed cleanup |
| --- | --- |
| 0 | Tail call `0x29ee290` with the initial filter at offset zero. |
| 3 | Check wait state `+0x572` and nested states `+0x558` and `+0x552`. Depending on progress, drop acquisition at `+0x390` or `+0x420` via `0x29f5390`, or the timeout at `+0x488` via `0x29e4430`. Release the moved filter at `+0x1b8`. |
| 4 | If `+0x500` is 3, drop the range query at `+0x410` via `0x29e7380`. Free nested topic blooms at `+0x3d0`, address blooms at `+0x3b8`, and logs at `+0x398`. Release the optional permit at `+0x380` and the moved filter. |
| Other | Return directly. |

The shifts by eight in the deallocations imply a 256-byte bloom stride.
The outer topic entries occupy 24 bytes, individual logs 216 bytes
and log topics 32 bytes. The call through `[rax+0x20]` uses the log's
dynamic byte-buffer operations. The permit release uses the saved count,
the mutex slow path if needed, `0x5ce5310` and the Arc decrement. Cleanup
landing pads cover remaining logs, the permit and filter after a panic.

## Comparison and limits

Rust 1.95.0, edition 2021, `-O`, overflow checks, 16 codegen units and
ThinLTO produced 833 bytes. Of these 747 match raw. All 737 bytes outside
24 four-byte PLT32 or GOTPCREL fields match. Only this FDE qualifies among
28 FDEs of length 833. Binding the Rust symbols to the listed target
destinations gives 833/833 bytes. GOT entries and the unwind PLT slot are
checked separately. The CIE, CFA program, personality, 97-byte exception
table with 15 call-site rows and action filters agree.

A 128-byte bloom compiles to the same extent but disagrees at offsets
200, 265 and 682. A missing relocation, a short extent and an opcode change
are rejected. A redirected range destructor survives masking and fails
placement. Tests exercise unstarted and permit-pending cancellation,
cancellation while the archive worker is blocked with spans 4 and 5, and
release after a short final read.

The filter, row and log representations are local models of observed layouts.
The resolver, quota decision, bloom construction, per-block collector and
database are opaque to the destructor comparison. The tests supply synthetic
inputs there. The direct helper bindings establish destinations only.
Dynamic byte-buffer vtable contents, helper equivalence, the handler poll,
runtime behavior and whole-ELF identity remain outside this comparison.
No component gate or inventory denominator changes.
