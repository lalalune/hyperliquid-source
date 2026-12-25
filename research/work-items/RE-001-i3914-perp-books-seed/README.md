# RE-001 #3914 · Reader of a perp dex's books from JSON: 0x3f81d30

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Question: [RE-010-dex-perpdex-book](../RE-010-dex-perpdex-book/README.md) left open why 0x3f81d30 needs 735 bytes while its
build gives 719. What is the function?

## Result

| FDE | Bytes | Raw equal | Outside 27 fields | Status |
| --- | ---: | ---: | ---: | --- |
| [0x3f81d30,0x3f8200f) | 735 | 628 | 627/627 | matched |

It is not `deserialize_seq` but the seed, `<PhantomData<Books> as DeserializeSeed>::deserialize`, for a wrapper around the
vector of books, with serde_json's sequence reader inlined.

* It lies in the run 0x3f80c30..0x3f87b5b of seed readers, not among the `deserialize_seq` bodies (0x3fbd7c0 onwards).
* Like the others in that run it returns without `mov rax, rbx`. All 39 registered `deserialize_seq` windows of 690 to 800
  bytes have that move. The 719-byte build is a `deserialize_seq` with it, and one constant is loaded elsewhere.

[driver.rs](driver.rs) is our Rust, linked by [build.sh](build.sh) to the state library of RE-010-dex-perpdex-json with the
book layout of RE-010-dex-perpdex-book (rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units, vendored
crates only). [check.py](check.py) compares the complete FDE, resolves every field, requires one name per place and one
place per name, and requires that changing one unmasked byte fails. [test_packet.py](test_packet.py) repeats this on the
committed body. [offline.log](offline.log) has two builds with empty cargo homes.

Direct callees, none credited here: 10 of 12 are equal outside their fields, among them `visit_seq` (0x389b9f0), `end_seq`
(0x3ef3560) and the book drop (0x3d964d0). `peek_error` differs (207 against 102 bytes) and `sdallocx` is a stub. The
expected-type table and both source locations are equal outside pointers.

## What the match depends on

| Change | Effect |
| --- | --- |
| books read as a plain vector | `deserialize_seq`, 719 bytes |
| driver in one codegen unit | 735 bytes, 386 of them different |
| the same and no second user of the `io::Error` drop | 687 bytes |

A second caller of `visit_seq` and of the `io::Error` drop are build devices for the codegen context. They and the
hand-written passthrough are not claims about the node's source; the node may use a derived newtype.

## Component

The only caller is the PerpDex reader 0x4042ae0 (two calls), which is dex-registry. The window is registered there as a
vendored-crates instance, like the vector reader 0x3fc7310. It does not count for l1-shared.

## Limits

Unwind tables are not compared. The wrapper's name is ours. This does not explain the temporary at rsp+0x60 of the caller,
which RE-010-dex-perpdex-json reproduces with a plain vector only.

## Replay

From the repository root, with a fresh directory directly under work/. About three minutes. Static comparison only; no
built program or node is run. Needs pyelftools 0.33.

```sh
python3 -B research/work-items/RE-001-i3914-perp-books-seed/check.py
python3 -B research/work-items/RE-001-i3914-perp-books-seed/check.py --rebuild work/pb
python3 -B -m unittest research/work-items/RE-001-i3914-perp-books-seed/test_packet.py
```
