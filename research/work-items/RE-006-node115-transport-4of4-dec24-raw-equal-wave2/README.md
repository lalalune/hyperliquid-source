# RE-006 #3911 · Blind relocation placement of eleven maybe_block_in_place windows

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered or changed and no gate changes.

## Result

Eleven windows, 9,949 bytes, equal #115 in every byte after their relocation fields are filled in
([records.json](records.json), [placed.bin](placed.bin)). The source packets RE-012-i3911-rwlock-maybe-block-in-place
and RE-012-i3911-net-utils-maybe-block-in-place-wave2 and -wave3 leave their per-instance calls masked.

| Window | Bytes | content | witness | sole | sibling | near-ref |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x4e44fd0` | 748 | 16 | 8 | 3 | 7 | 0 |
| `0x4e45700` | 802 | 16 | 8 | 3 | 7 | 0 |
| `0x4e462b0` | 740 | 16 | 7 | 3 | 7 | 0 |
| `0x4e46b50` | 748 | 16 | 8 | 3 | 7 | 0 |
| `0x4e47060` | 748 | 16 | 8 | 3 | 7 | 0 |
| `0x4e47570` | 897 | 13 | 8 | 4 | 7 | 0 |
| `0x4e47ca0` | 748 | 16 | 8 | 3 | 7 | 0 |
| `0x4e483d0` | 898 | 16 | 8 | 4 | 7 | 0 |
| `0x4e48760` | 1364 | 16 | 11 | 7 | 7 | 3 |
| `0x4e49110` | 888 | 13 | 8 | 4 | 7 | 0 |
| `0x4e4a1e0` | 1368 | 13 | 10 | 4 | 7 | 2 |

## Method

Method and checker are those of [the first wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave1/README.md) with
the lookups of [the storage packet](../RE-009-node115-storage-4of4-dec24-raw-equal-wave2/README.md): the eleven windows
are `0xCC` in the image used for every lookup. [sole.py](sole.py) adds:

| Rule | Basis outside the window |
| --- | --- |
| `sole` | The linker keeps a function only if something refers to it. Outside the C libraries every function of #115 is named by a pointer, call, jump or `lea`. The functions left without one when a window is ignored are therefore called by it. There are as many as open callees, and the registry already names each (Tokio `with_scheduler`, lock scope, decoder, drop) |
| `witness` | Thread-local offsets are the immediate in unmeasured functions with the code of a compiled function that uses the same symbol; all agree |
| `content` | Panic locations of the harness stand for a source position of #115, looked up by file, line and column |
| `sibling` | For a symbol with several equal copies: the copy named by the nearest unmeasured function with the code of a compiled function that uses it, here another `maybe_block_in_place` instance |

For `sole`, references from the other ten windows are read; references from the window itself are not. The harness
sources are those of the source packets. [harness/tokio](harness/tokio) builds their tokio 1.53.1 from the repository,
without a registry.

## Limits

- `sibling` (77 fields) and `near-ref` (5) are heuristics: they assume one copy per codegen unit. Their error rate was
  not measured. The windows were kept because they came out equal.
- The three source positions `base/src/u.rs:531:9`, `net_utils/src/rw_lock.rs:125:37` and
  `z_forks/bincode-fork/src/lib.rs:171:22` are inputs from the source packets.
- `sole` relies on the registry's identity of the callees, and finds the callee without comparing it with the harness,
  where it is a stand-in.

## Not placed

`0x4e465a0` and `0x4e49490` also call drop glue that other functions share, so `sole` does not find it.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # four harnesses twice, about three minutes
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave2_115.py

[offline.log](offline.log) is the output of the second command.
