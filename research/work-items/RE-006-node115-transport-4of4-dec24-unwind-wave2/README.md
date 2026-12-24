# RE-006 #3911 · Unwind records of 33 more transport windows

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

`tools/unwind_registry.py` finds no `equal` verdict for 87 first-party transport windows after
[the first closure packet](../RE-006-node115-transport-unwind-closure-dec24/README.md). Several of those windows hold
bodies filled in by relocation packets, which have no compiled record. Do the harnesses that first compiled the bodies
give the unwind record of #115?

## Result

33 of the 87 are equal ([records.json](records.json), [results.tsv](results.tsv)): 20,517 code bytes,
2372 FDE bytes and 1610 exception table bytes. One of them, `0x567bc40`, had a padding-only
verdict before. The checks and the ten corruption controls are those of the first packet's
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py); all 168 relocated direct calls and jumps go,
in #115, to an FDE start or a PLT entry.

| Harness | Sources | Windows |
| --- | --- | ---: |
| `blocking` | RE-012-i3911-rwlock-maybe-block-in-place, RE-012-i3911-net-utils-maybe-block-in-place-wave2 and -wave3 | 13 |
| `ip-semaphore` | RE-012-node115-ip-semaphore-constructor | 6 |
| `async-greeting` | RE-012-node115-async-greeting, one unit | 5 |
| `rate-buckets` | RE-012-node115-rate-buckets | 2 |
| `chunk-write` | RE-012-node115-chunk-write, one unit | 1 |
| `lock-profiles` | RE-012-node115-lock-profiles | 1 |
| `lz4-timing` | RE-012-node115-rw-observers over the dependencies of RE-012-node115-lz4-timing | 1 |
| `tcp-stream-polls` | RE-012-node115-tcp-stream-polls, its report program | 1 |
| `lock-drop` | RE-012-i3911-lock-drop over RE-012-node115-rw-tracking-ctor | 1 |
| `forward-capture` | RE-012-i3911-forward-capture | 1 |
| `alert` | RE-002-node115-config-median-user-state-readers | 1 |

The packet sources are compiled unchanged. The Cargo roots in [harness/](harness/) are new: they keep the profile of the
source packet, and each registry package of its lock file becomes a path to the same version in this repository. No
lock file names a registry.

## Open

54 first-party transport windows still have no equal record in the imported ledgers or in these two packets:

- `0x4770f40` is equal in the original RE-012-node115-ip-semaphore-constructor build, but the registry-free root does not
  give its code. The cause is not known, so it is not counted.
- `0x16eee50 0x232b9b0 0x2b782e0 0x477ad40 0x4781450 0x5ab6df0` differ in the builds tried only by four
  `DW_CFA_nop` bytes: the function is the last of its object.
- The others were not bound by the builds tried; some packets record exception table checks of their own.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 11 harnesses twice, about 2 minutes
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave2_115.py
