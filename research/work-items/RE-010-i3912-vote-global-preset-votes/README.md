# RE-010 #3912: the preset votes of the vote_global executors

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component action-wire.

Three whole `.text` functions (257 bytes each, 771 in all) equal compiled Rust outside 18 relocation fields; 711 bytes
are raw-equal. Each is called once, by one `vote_global` executor:

| Function | Caller | Offset of the chain byte |
| --- | --- | --- |
| 0x2c677d0 | 0x28cd7a0 | 0xb9a |
| 0x55e7cb0 | 0x538cd30 | 0xb9a |
| 0x55e7dc0 | 0x5397b50 | 0x170a |

## Findings

- The function returns a `Vec` of votes, 240 bytes each. If the chain byte is 3 it holds two fixed votes, otherwise
  it is empty. The votes are tag 88 with the text `io` and 50,000, and tag 119 with 1, 150,000,000,000,000 and
  300,000,000,000,000.
- 0x538cd30 and 0x5397b50 have the same size (44,573 bytes) but are not copies of one function. They work on two state
  types with the chain byte at different offsets. The source here is generic over that offset and compiles to one
  function for each.

## Relocations

Every field leads to the same address in all copies: `malloc` 0x6355830 and `sdallocx` 0x635de30 of jemalloc,
`handle_alloc_error` 0x141e251, `raw_vec::handle_error` 0x141e264 and the `_Unwind_Resume` stub 0x63f0a50.
Windows of one compiled function therefore meet rule (h) (issue 3929).

## Limits

- Names are descriptions. Which chain the value 3 means, and what the two votes do, is not shown here.
- The other variants of the vote type are not described; `Other` only gives it its size.
- The executors themselves (135,006 bytes) are still unmatched, so the identity gate stays false.

Two other callees were tried and do not match yet:

- 0x2bee670 (235 bytes) stores a new height at +0x10e8 if it is below the height stored there (else error 0x77) and
  within 50,000 above the height at +0x28 (else error 0x76). The closest source gives 226 bytes. The target first uses
  the plain sum when it does not overflow, and only otherwise the saturating one.
- 0x2bedcb0 (618 bytes) replaces the `L1Map<u64, bool>` at +0x3b8. It returns error 0xfa if, for a flagged row, every
  entry that the row's market lists is in use. In the target `btree_map::Iter::next` is a call; rustc inlines it here.

## Replay

```sh
python3 -B research/work-items/RE-010-i3912-vote-global-preset-votes/verify.py
CARGO_HOME=$(mktemp -d) python3 -B research/work-items/RE-010-i3912-vote-global-preset-votes/verify.py --build work/preset-votes
python3 -B tests/test_vote_global_preset_votes_115.py
```

rustc 1.95.0, `opt-level=3`, overflow checks, ThinLTO, 16 codegen units. All dependencies are vendored in `src/`.
