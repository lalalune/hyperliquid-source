# RE-001: tag 89 foundation copies of library drop glue with the dependency of the window they copy

- Component: `foundation` (issue #3906). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is read as data and never run.
- Claim status: attribution correction. No bytes are newly compared, no window is added, moved or withdrawn, no gate changes.
  Only the `dependency` field of 89 windows changes; they stop counting as foundation first-party code.

## Why

The registry holds copies whose label names the window they copy (`masked twin of FDE 0x...`, `same-destination duplicate of <id>`,
`exact copy of <id>`). Most copies of tagged library code carry the tag of their original. 89 under foundation did not:
all from `RE-001-node115-upper-twins-3`, copies of `core::ptr::drop_in_place` for alloy, clap, rayon and jsonrpsee
types (88 tagged `rust-core`) and one `alloc::vec::IntoIter` drop (`rust-alloc`). Plain drop glue of library types is a
dependency, so these 15,215 bytes were wrongly counted as foundation first-party code.

## What was checked

`verify.py` looks at every foundation window whose label names an original and resolves that original in the registry. It
adds the original tag only when the two #115 bodies are the same function:

- same length, and every instruction decodes;
- the same instruction bytes once RIP-relative and branch displacement fields are blanked;
- every call, jump and RIP-relative operand reaches the same absolute address (or the same offset when it stays inside
  the function). So the copy calls the same callees and reads the same data as the tagged original.

| Verdict | Windows | Bytes |
| --- | ---: | ---: |
| copies examined | 728 | 117,187 |
| **same function, tag added here** ([tagged.tsv](tagged.tsv)) | **89** | **15,215** |
| same function, tag already present before this packet (control: the rule agrees with earlier tagging) | 233 | 28,773 |
| tag present, bodies differ (masked twins with other callees; untouched) | 236 | 52,982 |
| original untagged (copies of first-party windows; untouched) | 170 | 20,217 |

No copy of a tagged original failed the check, so no window was kept back for differing bytes or destinations.
Counts are from the run on main before tagging; after it, [summary.json](summary.json) shows 322 windows (43,988 bytes)
as "same function, tag present". [review.tsv](review.tsv) has one row per examined window and [offline.log](offline.log) the raw run before and after.

## Reproduce

```sh
python3 research/work-items/RE-001-node115-foundation-copy-tags/verify.py
python3 tools/run_tests.py --only tests/test_foundation_copy_tags_115.py
```

`verify.py --apply` wrote the tags once against the registry of main; later runs find them present and change nothing.
