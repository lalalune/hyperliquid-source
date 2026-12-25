# RE-006 #3911 · Unwind records of 12 more transport windows

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux; `sampler` keeps the plain `-O` of its source packet.
  Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[Wave 4](../RE-006-node115-transport-4of4-dec24-unwind-wave4/README.md) left 16 first-party transport windows without a
comparison. Which of them can still be built from the sources in this repository, with the unwind record of #115?

## Result

12 are equal ([records.json](records.json), [results.tsv](results.tsv)): 6734 code bytes, 848 FDE bytes and 311 exception
table bytes. The checks and the ten corruption controls are those of
[closure.py](../RE-006-node115-transport-unwind-closure-dec24/closure.py).

| Harness | Sources | Windows |
| --- | --- | --- |
| `ip-pool` | RE-012-i3911-a-pool | `0x4770830 0x154f790` |
| `lock-delay` | RE-012-i3911-a-delay | `0x47744e0` |
| `gossip-request` | RE-005-node115-transport-runtime-logic-byte-matches | `0x5aac6a0` |
| `digest-debug` | RE-009-node115-storage-abci-debug-byte-matches | `0x5a2ead0` |
| `alert-save` | RE-012-i3911-alert-save, its level 2 and level 3 builds | `0x4773b90`, `0x4783f20` |
| `site-entry` | RE-012-i3911-rwlock-delay-entry | `0x4771f70` |
| `sampler` | RE-012-node115-lz4-timing/sampler-placement | `0x47855c0` |
| `getters` | RE-012-node115-registry-keys, second probe | `0x4785a10` |
| `two-pass` | [harness/two-pass](harness/two-pass/lib.rs), new | `0x232b860 0x58238a0` |

`0x154f790` and `0x5a2ead0` are registered as copies of other functions; the harness builds the function they copy.

What the harness changes, apart from replacing registry packages by crates of this repository:

- **Padding.** LLVM pads the last FDE of an object to eight bytes. In `site-entry`, `sampler` and `two-pass` ours had the
  padding and #115 has none, so one small function was added to the unit. For `0x4785a10` it is the reverse. Functions
  are ordered by symbol, so its type is renamed to `CodecUse` in the scratch copy to come last. This gives the record of
  #115. It does not show the original neighbours or names.
- **Moved sources.** `alert-save` cuts the writer out of `rate_config/file.rs` before two callers that were added later.
  `getters` supplies three names that the report tasks import from their parent since.
- **`two-pass`** is a stand-in. The code of the two encoders depends on the types and callers around them: the program of
  RE-012-node115-greeting-write gives 332 and 328 bytes with today's `src/`, and 329 and 322 as in #115 with the sources
  of 3dd891ad20. The stand-in has the function as it was, the two-word configuration and the eight error kinds, and an
  external body for the two passes. It says nothing about the greeting type or the passes.

## Open

Four first-party transport windows have no comparison:

| Window | State |
| --- | --- |
| `0x2d4e520` | copy of the report writer `0x476f710`; today's build has 518 bytes, not 521: it passes the `io::Error` to its destructor by value, #115 by reference |
| `0x26ff830` | the program of RE-012-node115-transport-evm-decode no longer inlines the page decoder (807 bytes, not 2012) |
| `0x2ce1590` | its packet builds an unequal body; the registered one was placed separately |
| `0x4781f10` | the patch of RE-002-node115-tcp-traffic-order-link no longer applies; two other builds give 647 and 848 bytes, not 811 |

Relocation placement, callees and data are separate questions.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave5
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 9 harnesses twice, 3 minutes
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_wave5_115.py

[offline.log](offline.log) is the output of the second command.
