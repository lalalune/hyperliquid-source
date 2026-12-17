# RE-002 #3929 · Boxed Error cleanup and formatting in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Two existing comparisons attributed the destructor at 0x2c96e20 to a Tokio reusable future and the formatter at 0x2cd3aa0 to an H2 stream state. Their unlinked compiler bytes are identical to the sections emitted for a different type. The surrounding tables, caller and payload identify these two roles as cleanup and Debug formatting for an Error containing a boxed error. The exact crate identity remains open.

| Role and FDE | Length | Object bytes equal | Local link bytes equal | Unresolved four-byte fields |
|---|---:|---:|---:|---|
| Drop 0x2c96e20 | 131 | 119 | 119 | 68, 119, 127 |
| Debug 0x2cd3aa0 | 177 | 153 | 153 | 23, 52, 59, 80, 136, 157 |

Neither whole FDE matches. All 272 bytes outside relocations agree. No operand recovered from the target enters a candidate.

## Independent evidence

The 16-byte, eight-aligned Error table at 0x644e708 and its Display supertrait at 0x644e6e8 point to the same drop and Display functions. The 422-byte caller at 0x2cc9e30 stores the Error table at two points, with the load instructions at offsets 219 and 331. Cleanup calls at offsets 362 and 389 reach 0x2c96e20. Both paths support a boxed Error role. The local and captured Error tables agree on the shape and comparison of all eight code slots outside relocations.

The captured Debug function reads the five-byte labels `Error` and `inner`. Its reference formatter table at 0x644efa0 leads to the 16-byte helper at 0x2c7c080, byte-identical to the corresponding local helper. The earlier H2 peer at 0x14e2a80 reads `State` and `inner` instead. The archived trial failed at nine bytes across the two labels and the reference table. That trial and the subsequent partial comparison remain available in RE-002-i3929-vendor-peer-relocations.

The earlier complete destructor prediction in RE-002-node115-tokio-peer-link used target-derived relocation evidence. This independent comparison restores the three unresolved compiler fields. The accepted and rejected historical candidates are checked against their own digests. Both previous registry records and their prior compiler inputs remain in the candidate history.

## Reproduction and limits

The probe reuses the locked axum-core 0.3.4 harness from RE-002-node115-tokio-error-vtables. The original 100-byte destructor called an out-of-line cleanup on the unwinding path. The final crate's LLVM cold-callsite inline threshold of 225 produces the 131-byte shape. This is an experimental build setting. The captured build flags are unknown. The previous 100-byte result remains a failed control, and the local TypeId payload still differs from the captured one.

With rustc 1.95.0, offline Cargo cache, GNU readelf, Python 3, Capstone and pyelftools, run from the repository root

```sh
packet=research/work-items/RE-002-node115-tokio-boxed-error-role
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --root "$scratch/$tag" --build
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two clean builds reproduced the complete sections and the target comparisons. The default check verifies each local executable against its own objects and compares the unmodified sections and target evidence. `local.json` separately preserves build-specific hashes, linked addresses, symbols and raw differences. Use `--strict-local` to check this file for exact reproduction too, or `--output-dir` to save a separate run. The comparison rejects 272 individual non-relocation flips and nine omitted fields. No probe or captured executable was run.
