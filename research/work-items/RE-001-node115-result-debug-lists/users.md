# RE-001 #3929 · Does the startup diagnostic actually format successful heights?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Foundation,
rust-core dependency. Static supplement to the [Result comparison](README.md).

The [startup scan](../RE-012-node115-startup-end-height-rebuild/README.md)
identifies the outer vector as per-directory end heights from
`replica_cmds`. The missing link is the element formatter selected
at 0x5b3e72c. The successful word in this instantiation is consistent
with a height, but the scan constructs this specific diagnostic only
when there is **no successful height**.

## Observations

* At 0x595b2d2 the collector receives RSP+8 as its output. Its call at
  0x5acd0dc reaches 0x543dab0. There the call at 0x543db64 to the
  [directory mapper](../RE-012-node115-startup-end-height-rebuild/exits/)
  saves RAX and RDX into R13 and RBP. Both continuations reach
  0x543db20, storing the pair eight bytes apart and advancing by 16.
* The scan reads pointer and count at RSP+16 and RSP+24. For row base
  B, RSI starts at B+24. The test at 0x595b2fd reads the low tag byte
  at B. A nonzero byte loops with RSI advanced by 16. Zero loads
  [RCX-32] at 0x595b306, i.e. the word at B+8, and leaves this loop.
  Only exhaustion reaches 0x595b324. No other direct branch in the
  scan enters that diagnostic or the interior of the scan loop.
* R14 on exhaustion still points to the vector at RSP+8. The scan
  pairs it with 0x5b3e6e0 at RSP+64 and RSP+72 and passes that pair
  with template 0x439f32 (`no end heights found `) to 0x5966e00.
* The vector formatter reads pointer and count at offsets 8 and 16.
  A zero count skips the entry loop. Otherwise 0x5b3e72c selects
  0x64a18f0. Each iteration spills the current pointer before advancing
  16 bytes. At 0x5b3e762 RSI points at the spill, RDX holds the table
  and RBP comes from 0x64dfa40, RELATIVE to 0x167e150.
* Compact and indented entry paths forward that reference in RDI.
  Their calls at 0x167e1b7 and 0x167e229 use [RDX+24]. The RELATIVE
  record at 0x64a1908 selects 0x5a2e420. This formatter dereferences
  RDI, forms the payload address at +8 and compares the **dword** tag
  with 1. Equality selects `Err`. The other branch selects `Ok`.

## Inference and limits

Assume normal System V returns, valid Result tags 0 and 1, an intact
vector and the previously inferred five-directory limit. Then the byte
and dword tests agree on which rows are errors. Across 63 ordered tag
sequences of length zero through five, six construct the diagnostic,
one per length. The empty vector has no row to print. The other five
cases can only dispatch Err rows. An earlier output failure can skip
a row. The verifier models the checked cursor arithmetic and compares
the first successful word offset with an independent tag search.

This links one use of the table. It does not establish unique ownership,
original Rust type names, actual file contents, dynamic execution, the
complete collector or formatting machinery, or behavior on invalid tags.
No new byte window or gate change.

## Replay

From the repository root on macOS arm64 with Python 3.14.5, Capstone 5.0.7 (x86-64 detail mode) and the pinned FDE index, run

```sh
make fde-index
p=research/work-items/RE-001-node115-result-debug-lists
python3 -B "$p/users.py" | diff -u "$p/users.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_result_debug_users_115.py
```

[users.log](users.log) includes ELF start and exclusive end VAs, raw
instruction blocks, literals and RELA records. Nine independent
last-byte bit flips in the tag checks, loop branch, vector and table
references, stride, argument transfer and two dispatch slots must fail.
Neither the captured node nor a compiled probe runs.
