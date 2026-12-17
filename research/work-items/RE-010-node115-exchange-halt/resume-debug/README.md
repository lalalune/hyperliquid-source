# RE-010 #3920 · HIP-3 resume error formatting

DEX registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c4416f556c1a5d56ce5be4700732e994294a026c. The [resume callers](../resume-links/)
pass the error at +0x10 on the stack and vtable 0x648c5f8 to unwrap_failed
for missing PDI. The previous derived Debug would print UnknownPdi.

## Reproduce

From repo root with Python 3.12, Capstone 5, binutils 2.42 and rustc
1.95.0. Only our own test executable runs. No Cargo or captured execution.

```sh
p=research/work-items/RE-010-node115-exchange-halt/resume-debug
for i in A B; do
  python3 -B "$p/check.py" resume-debug-$i > work/debug-$i.log &&
    cmp "$p/offline.log" work/debug-$i.log || exit 1
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

The [log](offline.log) retains compiler output, raw and placed bytes,
four relocations, readelf FDEs and dispatch instructions. ELF VAs
subtract 4096 for code, zero for literals. Vtable +24 leads to Debug.
The independently authored resume_debug.rs uses a Display reference
from a separate resume_error.rs rlib. Its two-byte format template
matches 0x43b857. Place PC32 and GOTPCREL with observed symbols or
slots minus field VA minus four. No masks. Both builds agree.

| Controller candidate | Exclusive range | Raw equal | Placed |
|---|---|---:|---:|
| Debug adapter | 0x46ef6d0..0x46ef70a | 46/58 | 58/58 |
| core Display for reference | 0x46dd810..0x46dd819 | 5/9 | 9/9 |

Zero raw and two placed function matches. Each displacement mutation
failed. Treat the second as shared dependency code. The first also
has no unique source attribution. Both are conditional on bindings.

GOT 0x64e28a0 reaches the [shared display switch](../../RE-001-node115-staking-error-display/).
Two selected u16 entries lead directly to writer method +24 with
a literal slice. For 0x156 the bytes say Invalid perp DEX. For 0x178
they say Perp DEX disabled. Both matched Rust Debug and Display,
including alternate Debug and writer error propagation. Shifted arm
and string addresses and truncated lengths failed for each. The
disabled value is returned by the check. Display on that path is
a separate consumer possibility.

## Limits

No claim on the full 418-way body, other payloads, formatting engine,
runtime vtable, error layout or gate. The two-variant type tests text
only. Next connect the observed panic text and cleanup behavior to
both exchange layouts.
