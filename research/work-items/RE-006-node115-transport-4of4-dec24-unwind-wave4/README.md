# RE-006 #3911 · Unwind records of 19 more transport windows

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[Wave 3](../RE-006-node115-transport-4of4-dec24-unwind-wave3/README.md) left 35 first-party transport windows without a
comparison. Which of them do the sources in this repository give, with the unwind record of #115?

## Result

19 are equal ([records.json](records.json), [results.tsv](results.tsv)): 12910 code bytes, 1292 FDE bytes and 729 exception table
bytes. The checks and the ten corruption
controls are those of [closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness | Sources | Windows |
| --- | --- | --- |
| `profiled-mutex` | RE-012-node115-profiled-mutex-site-constructors | `0x5ab1ce0 0x5ab20d0` |
| `write-sampling` | RE-012-node115-rw-write-sampling-builder | `0x567bb70 0x5626340` |
| `owned-lock` | RE-012-node115-whole-transport-proof | `0x4e47900` |
| `channel-error` | RE-012-i3911-channel-error, `src/net-utils/src/channel.rs` | `0x4775560` |
| `signatures` | RE-012-i3911-wire-signature-bincode-encoders | `0x232d9e0 0x2cd80f0` |
| `greeting-writer` | RE-005-i3907-tcp-greeting-writer | `0x2cd8270` |
| `lz4-poll`, `traffic-poll` | RE-012-node115-tcp-reports | `0x4784e90`, `0x4781880` |
| `receive-select` | RE-012-node115-receive-select, `src/net-utils` | `0x2ced6b0` |
| `shared-encode` | data wave 3 of this series | `0x5861cb0` |
| `lz4-decoder` | data wave 2 of this series | `0x477f8c0` |
| `greeting-debug` | data wave 2 of this series | `0x2b40880 0x2c7ca40 0x2cd3e80 0x57d12a0 0x5aa85a0` |

- `0x2ced6b0`: our record was padded to eight bytes as the last one of its object, and #115 has no such padding. The
  harness keeps one more method of the same type, `Receiver::pending`, which changes the total size of the other
  records. This shows that such an arrangement gives the record of #115, not what the original neighbours were.
- `0x5861cb0` had a padding difference in an earlier ledger. The program of data wave 3 has no difference.

No lock file names a registry. The two roots in [harness/](harness/) are new; the others are those of the earlier
packets. jemalloc is only declared there.

## Open

16 first-party transport windows have no comparison here or in the packets of wave 3: `0x154f790 0x232b860 0x26ff830
0x2ce1590 0x2d4e520 0x4770830 0x4771f70 0x4773b90 0x47744e0 0x4781f10 0x4783f20 0x47855c0 0x4785a10 0x58238a0 0x5a2ead0
0x5aac6a0`. A build of `src/net-utils/src/gossip/greeting/decode.rs` with the program of
RE-012-node115-transport-greeting-decode does not give the code of `0x2ce1590`. Relocation placement, callees and data
are separate questions.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave4
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 12 harnesses twice, 4 minutes
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave4_115.py

[offline.log](offline.log) is the output of the second command.
