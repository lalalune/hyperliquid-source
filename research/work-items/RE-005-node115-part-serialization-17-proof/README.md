# RE-005 #3907 response discriminant errors on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`. The composed decoder previously
retained the failing branch and value but had no projection of the allowed
variants or native type name. The new Error::unexpected_variant accessor
preserves existing enums and cursor semantics. No dependency changes.

## Observations

The verifier reads the pcrel sdata4 FDEs from the ELF and checks all direct
jump destinations for instruction alignment inside each decoded range.
The response at 0x5aac7c0 calls 0x5821150 three times. Success byte 18
selects the u32 at stack offset 4. The option path reads one byte directly.
The four error paths write response word 5 and error byte 5. The rejected
value occupies +12, the name pointer and length +16 and +24, and a pointer
to a 16-byte descriptor +32. The nested paths pack the high dword via
0x5aacbed and select the length from the high lane with shufpd immediate 2.

| Check | Invalid edge | Name VA / bytes | Descriptor VA | Last accepted |
|---|---|---|---|---|
| outer | 0x5aac7fe → 0x5aac9ba | 0x93c571 / 17 | 0x456bb0 | 2 |
| result | 0x5aac966 → 0x5aaca30 | 0x93c428 / 156 | 0x451270 | 1 |
| client error | 0x5aaca0d → 0x5aacb32 | 0x93c560 / 17 | 0x451c60 | 6 |
| option | 0x5aac87a → 0x5aaca7f | 0x917481 / 52 | 0x451270 | 1 |

## Interpretation and limits

Reading the descriptors as little-endian (zero u64, lower u32, upper u32)
gives inclusive ranges consistent with the dispatch comparisons. This is
a logical projection for these four paths only. No meaning is assigned to
padding or to other descriptor forms. The Rust envelope and ClientBlocksError
have their own tag readers, while the nested Result uses node115-u32-varint.
The tests enter through decode_prefix_with_success and exercise these three
readers plus the option byte. Address-vector source is included by path.
ClientBlocks success and record internals remain outside this comparison.
No new registration candidate. The parent already has catalogue window
node115-re005-gossip-rpc-response-5aac7c0. No compiler identity, complete
native ABI, indirect CFG closure, runtime or gate claim.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0. Run from repository root with hydrated ELF.

```sh
P=research/work-items/RE-005-node115-part-serialization-17-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
```

Proof of change: The verifier compares eight printed Rust diagnostics with
ELF-derived names and bounds at first invalid and maximum values. Tests also
check suffix and charge, eight one-short budgets, and three malformed integer
markers. Each of the four descriptor uses is challenged by flipping bit zero
of its upper bound after image authentication. The two shared descriptor
references are challenged separately.

Runtime logs: offline.log contains selected Capstone disassembly, descriptor
bytes, exact Cargo command, test summaries and comparison results. Only
independent Rust runs. The target is read statically. Full suite and sync
are delegated to integration per assignment.
