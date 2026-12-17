# RE-001: Foundation FDE twins in node #115

- Component ID: foundation (window attribution inherited from each canonical window; 1,012 of 1,067 carry the canonical's public `dependency` tag)
- Target release and full SHA-256: Linux x86-64 hl-node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (byte comparison) plus explicit unresolved relocation identity
- Registry: windows are written to the shard `research/byte-windows/fde-twins-foundation.json`, listed in `research/byte-windows.json`.
- Scope: complete `.eh_frame` FDEs in `.text` that overlap no registered node #115 window and whose whole body repeats an already registered offset-aligned foundation window. Excluded: TLS/relaxed relocations, partial FDEs, windows shorter than 24 bytes, and any gate change.

## Question

Which unwind-indexed functions that are not yet in the measured denominator have bodies that the pinned compiler output of an existing foundation window already reproduces, and which relocation targets remain unproven?

## Reproduce

```sh
make fde-index
python3 research/work-items/RE-001-node115-foundation-fde-twins/rebuild.py --register
python3 -m unittest tests/test_foundation_fde_twins_115.py
```

`--reregister` skips the search: it reloads `windows.json`, drops any twin that a newer registered window now overlaps or whose canonical window was removed or re-sourced (counted under rejected trials) and registers the rest. It is used to resolve registry merge conflicts; a full `--register` run finds a superset.

`make fde-index` writes `work/index/node-115-fde.tsv` from a static `.eh_frame` parse. The script authenticates the ELF digest, reads section headers, the FDE index and `research/byte-windows.json`. It never executes captured code. Candidates are found by FDE length plus an instruction shape (capstone 5) that masks only RIP-relative displacements and rel32 call/jump immediates; the shape is a filter only.

## Evidence and comparison

A candidate is accepted only if all of the following hold:

1. It is one complete FDE extent and overlaps no non-twin registered node #115 window.
2. Its length equals the canonical window, and `tools/byte_progress.compare` on the canonical window's own pinned compiler bytes and relocation records returns `relocation_qualified` (every byte outside the recorded relocation fields is equal).
3. Every relocation is PC-relative (kinds 2, 4, 9, 41, 42) with no relaxation, and each resolved destination falls in the same ELF section as the canonical's; every `.text` PLT32/PC32 destination is itself an FDE start.

| Metric | Value |
| --- | ---: |
| Accepted twins | 1,067 |
| Bytes compared | 347,566 |
| Raw-equal bytes | 319,776 |
| Raw-equal whole windows | 14 |
| Canonical windows reused | 214 |
| Relocation fields | 7,379 |
| Fields resolving to the canonical's own destination | 4,172 |
| Twins whose every destination equals the canonical (includes the 14 without relocations) | 91 |
| Rejected trials: non-relocation byte difference | 12,106 |
| Length range (bytes) | 25 to 14,641 |

Normalization mask: only the 4-byte relocation fields listed per record in `windows.json`. The test re-reads every target body, rechecks its SHA-256, recompares it and flips one unmasked byte per twin, which must fail.

## Limitations

- 3,207 relocation fields reach a different destination than the canonical. These twins are distinct monomorphizations that share machine code. Their callee/data identity is **unverified**, and each registry label says so. They count as relocation-qualified bytes, not as recovered source for the different callee.
- Component and dependency attribution is inherited from the canonical window. Caller-based ownership of each twin is not established, and a shared generic helper counted here is not foundation completion.
- No gate is requested. The foundation `identity` gate remains false.

## Next question

For the 976 twins with differing destinations, resolve each differing destination to a registered window, or record it as an unregistered FDE, so that relocation identity can be upgraded from section-level to function-level.
