# Token row iterator placement (RE-015, #3921)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The existing [iterator and set evidence](../RE-015-i3921-token-rows-next-229b520-115/)
provides the four unlinked Rust object slices. This packet resolves the
17 four-byte relocations of the step at 0x229b520..0x229b755. Raw
agreement rises from 500 to 565 bytes. The helper comparisons identify
operands only. No new function or gate credit is proposed.

## Ambiguity and selection

The predictor leaves the full 565-byte interval out of its .text view.
It discards the observed destinations and slots from the original
record. For each compiled helper it compares all equal-length unwind
ranges outside the compiler's relocation fields.

| Helper | Bytes | Matches | Nearest start |
| --- | ---: | ---: | --- |
| Set subtree clone | 773 | 7 | 0x245c110 |
| Set drop | 730 | 3 | 0x24722c0 |
| Reply drop | 105 | 2 | 0x2310630 |

Use the nearest of each. The clone calls itself and its cleanup and the
reply's cleanup both reach the selected set drop. Resolve the allocator
slots and unwind stub from the selected helpers. Require repeated
references to agree and check the unwind jump against the ELF PLT
relocation. Resolve memcpy from GLOB_DAT and Rust library calls from
registered bodies with the corresponding symbols and unique relative
slots.

The compiler panic record for btree/map.rs:306:46 occurs at eight
addresses in the image. A byte-pattern scan finds 927 other sites with
a RIP-relative LEA of a matching record immediately followed by a
call through the unwrap_failed slot. The nearest site, 0x2322074,
selects 0x64304c0 for both references here. This scan is not a complete
instruction-boundary census.

Every field is computed as S + A − P, using the slot for GOT references.
The verifier compares the prediction with the complete step only after
placement. Tests also blank the entire step and substitute a different
same-shape set drop. The prediction is target-assisted. Proximity is a
heuristic specific to this build. Nothing here establishes independent
link order, the nominal set key type or an integrated collector build.

## Replay

From the root with the pinned #115 artifact available as data

```sh
python3 -B research/work-items/RE-015-i3921-token-row-relocation-fields/verify.py
python3 -B tools/run_tests.py tests --only tests/test_token_row_placement_115.py tests/test_i3921_token_rows_next_229b520_115.py
```

This comparison reuses the existing compiler outputs. The original
packet describes the separate Rust rebuild and 20-byte key control.
No captured code or probe needs to run.
