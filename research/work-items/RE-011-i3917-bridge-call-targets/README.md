# RE-011 · #3917 · What the bridge functions call and reference

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are
ELF VAs. Static parsing only. No captured executable ran. No gate change.

Question: which code and data that the counted bridge functions use has no
registered window yet?

## Method

[verify.py](verify.py) takes the functions that the
[inventory](../RE-011-i3917-bridge-function-inventory/) counts. It reads each
direct call, each jump out of the function and each RIP-relative operand, and
follows GOT slots to their value. The FDE decoder of
[RE-001](../RE-001-node115-function-owners/) and the text of `objdump` must agree
on the targets of each function. `objdump` also shows constants that are used in
place, which that decoder skips. They are included here.

## Result

- Code: 1,018 targets. 101 are counted bridge functions and 914 others have a
  window. The [stake test](../RE-011-i3917-bridge-stake-quorum/) and the
  [address reader](../RE-011-i3917-address-text/) got theirs in this change.
- Two functions have no window:
  - `0x1546aa0` (2,058 bytes), the short string table of the base crate. Three
    bridge functions call it.
  - `0x514ef40` (6,032 bytes), called by `0x4de2150`. It is a tree
    `ExtractIf::next` with the latency test of consensus inlined, so it is not
    bridge code by use.
- `0x63f0a50` is a PLT stub (`_Unwind_Resume`) and has no FDE.
- Data: 609 addresses. 453 lie in a registered window and 156 do not. These are
  mostly names of `Bridge2` members, contract texts, jump tables and six `.data`
  objects.

[open.tsv](open.tsv) lists every open target with its bridge callers.

```sh
python3 -B research/work-items/RE-011-i3917-bridge-call-targets/verify.py
(cd research/work-items/RE-011-i3917-bridge-call-targets && sha256sum -c MANIFEST.sha256)
```

## Limits

- A window means that a body was compared. It says nothing about whether the
  callee has the right owner or name.
- An address inside a data window is counted as covered. The reference itself is
  not compared here.
- Calls through registers and vtables are not followed.
- New windows elsewhere change `open.tsv`. Run with `--write` then.
