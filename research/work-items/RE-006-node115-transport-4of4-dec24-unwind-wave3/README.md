# RE-006 #3911 · Unwind records of seven more transport windows

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[Wave 2](../RE-006-node115-transport-4of4-dec24-unwind-wave2/README.md) left six windows whose record differed only by
four `DW_CFA_nop` bytes, and `0x4770f40`, whose code its registry-free build did not give. What gives the records of
#115?

## Result

All seven are equal ([records.json](records.json), [results.tsv](results.tsv)): 8416 code bytes, 524 FDE bytes and 534 exception table bytes. The checks and the ten
corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness | Sources | Windows |
| --- | --- | --- |
| `ip-semaphore` | RE-012-node115-ip-semaphore-constructor | `0x16eee50 0x4770f40` |
| `greeting-two-pass` | RE-012-node115-greeting-two-pass | `0x232b9b0` |
| `stream-connect` | RE-012-i3911-stream-connect-and-drops | `0x2b782e0` |
| `alert-decoder` | RE-012-i3911-alert-decoder | `0x477ad40` |
| `tcp-reports` | RE-012-node115-tcp-reports and `src/net-utils` | `0x4781450` |
| `blocking-recv` | RE-012-i3911-b-blocking-recv | `0x5ab6df0` |

- `0x4770f40`: its code holds the length of a source path, 29 bytes in #115 (`movq $0x1d,0x48(%rsp)`). The wave 2 root
  compiled the file under its long path and gave 133. With the `--remap-path-prefix` of the packet's own `build.sh` the
  code and the record are equal.
- LLVM pads the last FDE of an object file to eight bytes and the others to four. For five windows our record had the
  padding and #115 does not. The harness adds one function to the object, a `tail_probe` or a second instance of the
  same generic function, which changes the total size of the other records.
- `0x16eee50` is the reverse: #115 has the padding, so the function is the last of its object there. Functions are
  ordered by symbol. The harness names the crate `ip-sem` and the type `PerIp` `PerIpPool`, and the closure becomes the
  last one.

The harness never changes the window's function. The padding shows that such an arrangement gives the record of #115. It
does not show the original neighbours or names.

The Cargo roots replace every registry package by a crate of this repository, and no lock file names a registry. Four
are those of earlier packets. jemalloc is only declared, so `cc` and its two helpers are not needed. `tcp-reports` has
serde_json 1.0.152 for the 1.0.154 of its source packet; the other source packets with a lock file have the same
versions.

## Open

`tools/unwind_registry.py` and these packets have no `equal` verdict for 45 first-party transport windows. Ten of them
are compared in the `RE-006-i3911-transport-dec24-*` packets that matched them: `0x1548bb0 0x154c700 0x2ceda40 0x2cedc50
0x2cedf60 0x4772530 0x5ab2680 0x5ab2e60 0x2b788e0 0x5ab4390`. The other 35 are not compared
here. Relocation placement, callees and data are separate questions.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave3
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 6 harnesses twice, 2 minutes
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave3_115.py

[offline.log](offline.log) is the output of the second command.
