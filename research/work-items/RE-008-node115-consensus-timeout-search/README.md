# RE-008 | Search for the next timeout of a set of signers, 0x294bd80

- Component: consensus (its only caller is the collector 0x2351d60, which calls it twice). Issue: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

## Result

The complete function 0x294bd80..0x294c08e (782 bytes) equals a function that rustc 1.95.0 emits for the harness: 750 bytes are equal
without masking, the other 32 lie inside the eight relocation fields. The unwind program is equal and neither side has an exception table. It is
`Iterator::try_fold` of `into_iter().map(value).filter(signer in set)` over an owned ordered map, as used by `Vec::from_iter`.

RE-008-node115-consensus-timeout-rows matched the caller 0x2351d60 and left this function open: that build has 1,353 bytes, because the tree
step 0x2448aa0 is compiled into it.

## Observed

* Rows of the map are 248 bytes: a 20-byte key and a 224-byte value. The signer is the 20 bytes at +0x80 of the value.
* The set is searched inline (keys of 20 bytes compared with memcmp). A hit is copied to the result.
* A value without a hit is released: its own ordered map is walked with the step 0x2448aa0 and its ring of 96-byte rows is freed.

## Inferred

* The names (timeout, votes, members). The inner rows are read as a 20-byte key and a 72-byte value; the fields are not visible here.

## Operands

| Field | #115 | Harness |
| --- | --- | --- |
| +0x34, +0x1ea, +0x24b, +0x2e8 | memcpy | memcpy |
| +0x178 | memcmp | memcmp |
| +0xbc | 0x244f590, registered as `btree::map::IntoIter::dying_next` | the step of the outer map, equal body (938 bytes) |
| +0x265 | 0x635de30 `_rjem_sdallocx` | the same name |
| +0x2b7 | 0x2448aa0, registered as `btree::map::IntoIter::dying_next` | the step of the inner map, equal body (938 bytes) |

## Build

`harness/Cargo.toml`, release profile (opt-level 3, overflow checks, thin LTO), 5 codegen units, v0 symbol names. `harness/jem` declares the calls of
tikv-jemallocator without the C library, because the objects are compared and never linked. The harness has two more functions that walk the same
two trees. At 2, 4, 7, 8 or 16 units the search has another length (1,451 or 1,353 bytes); at 3 or 6 units, or without the two functions, it is compiled into its caller. The unit count is a finding about this harness,
not about the node's crate. The caller 0x2351d60 is not equal in this build and is not claimed here.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-timeout-search/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_consensus_timeout_search_115.py
```

`verify.py` alone replays the stored body; `offline.log` is the output of the first command. The controls change an opcode, a field, a binding and the
unwind program, and shorten the body; each must be rejected.
