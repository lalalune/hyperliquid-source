# RE-010 #3924 · validator_l1_stream inner handler, three copies (partial: 714/712 B, no window)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). Component **action-dispatch**.
Static reads, local rustc 1.95.0 builds and LLVM diagnostics only; the node was not run.

| Copy | FDE | Caller (wrapper) | Validator set | Tracker |
| --- | --- | --- | --- | --- |
| direct | 0x2befe20..0x2bf00e8 | 0x285e110, 0x2c1df30 | exchange +0xd98 | +0x37f0 |
| timed | 0x54ccc20..0x54ccee8 | 0x514b820, 0x55214d0 | +0xd98 | +0x37f0 |
| recording | 0x54cc950..0x54ccc18 | 0x514b920, 0x54fd170 | +0x1908 | +0x4360 |

All three are 712 B and were open in the action-dispatch inventory. **Result: the rebuild is 714 B for each copy.
No byte window is registered and no gate changes.** With rip displacements and branch targets masked, every node
instruction is reproduced in order. The rebuild has one extra instruction: a 2-byte `jmp` right after `ret`. It is
a second landing pad that only jumps to the shared cleanup.

History: the first version of this packet (commit 7898679333) was 693 B. It lacked the node's separate drop of
the `rate` string after the vote call (`mov rsi,[rsp]; test rsi,rsi; je; mov rdi,r12`). That drop is now
reproduced (see the Source section).

## Observations (all three bodies; masked streams are otherwise identical)

- Arguments: rdi reply (112-byte `Result<(), Error>`, `Ok` = tag 0x1a2), rsi exchange, rdx user (20 B), rcx the
  action's string (24 B, moved). The copies differ only in the six field operands above (+0xb70 in the recording copy).
- The user is copied to a stack slot before the set check. The set is an enum whose capacity niche 0x8000000000000000
  selects a tree: tree → null root gives 0x95, else `search_tree` 0x35bd700 (out, root, height, &key), tag 0 =
  found; ring → `VecDeque::binary_search_by` 0x4557ad0 (&ring, &key), rax 0 = found. Not found → error 0x95, and the
  action string is freed from the caller's memory.
- After the check the string is moved to [rsp], and the 12-byte time at +0x60 is copied, with the u32 at +0x68 read
  first. The length test is `cmp 0x65; jae`, and over 100 bytes gives 0x158 with the local string's address at +8.
- Parse: GOT 0x64e4e60 → 0x43099f0 (out, ptr, len). A tag other than 0x1a2 is copied out whole. Otherwise the 16 B
  decimal at +4 (split 4/8/4) goes to `to_f64` GOT 0x64e4e68 → 0x5c44b40 (`Option<f64>`, `cmp rax,1`). Error 0xaf
  is built **before** that test. When the result is `Some`, it is dropped through 0x42320d0 (the shared 842 B error
  drop). Then the call is GOT 0x64e79a8 → 0x3c122f0 (reply, tracker, &time, user pointer as passed, rate in
  xmm0). The validator-dispatch packet reads that callee as the rate store, rejecting non-finite and negative values.
- The node's 0xaf path joins the parse-error copy, which writes all 112 bytes from registers (u16 @2, u32 @4,
  f64 @8, u32 @0x10, 92 B @0x14). The 92-byte temporary and the user copy share the slot at +0x40, and the 112-byte
  results share a 16-aligned slot at +0xa0.

## Source (crate/, MIT)

`crate/src/main.rs` is one macro body instantiated for each copy (one rebuilt function per node address), and
`crate/src/tags.rs` is the error layout model of RE-001-i3925-vaults-error-drop. Two changes there: E344 carries
the string pointer, and the non-dropping E0 filler is `[u128; 6]` (align 16). `crate/ext` holds the stand-ins
for the three external callees. They exist only for linking and are never compared. All dependencies are path
crates already vendored in the repository; Cargo.lock has no registry entries.

Forms established by the bytes, as reproduced here (inferences about the original source, not proof of it):

- `SmallSet::contains` reached through one more cross-module layer (`staking::Validators::contains`). With
  `-Cllvm-args=-print-imports` (diagnostic only), the handler's unit otherwise imports `search_tree` at depth 3 and
  inlines it. The extra layer puts it at depth 4, past ThinLTO's 100·0.7³ limit, so the call stays out of line.
- `.ok_or(Error::E175)` with the error drop kept out of line. `-Cremark=inline` shows the per-unit private
  drop glue inlined by the last-call bonus (cost −9135). A second user in the same module (`error_drop`, as in
  the vaults packet) prevents that. It is a build device, not a claim about the original module.
- `parse_rate(&str) -> Result<f64, Error>` passed to `record_rate(.., r: Result<f64, Error>) { let f = r?; vote }`.
  The `?` residual must live in an LLVM-inlined callee; otherwise its SROA slice has no lifetime markers and
  stack colouring cannot give it the user copy's slot (checked with `-print-before=stack-coloring`).

- The vote path's own drop. The node frees `rate` after the vote call with the pointer still in r12; GVN
  forwarded the load made before the parse call. The error paths reload it from [rsp+8]. So the vote path must
  reach a different IR drop block from the error paths. MIR gives `rate` one drop block for every `return` in its
  scope and another for the fallthrough end, so the reproduced form is:
  `if len <= 100 {} else { return Err(E344) }; let r = parse_rate(&rate); if let Ok(f) = r { vote(.., f) }
  else { return record_rate(.., r) }`. The early return for the length error (written with the `<= 100` test
  first) gives the node's `cmp 0x65; jae` block order. A `> 100` test lays the 0x158 block out inline. The
  error path still goes through `record_rate`, which keeps the 92-byte payload slice's lifetime markers.

Open, the last instruction: the node's LSDA has one call-site range, 0x2befec2..0x2beff5e, with one pad at
0x2bf00b6. It covers the parse call, `to_f64`, the error drop and the vote call. In the rebuild the vote call has
its own pad. MIR (`--emit=mir`) shows why: the `else` arm moves `r`, so `r` gets a drop flag. The vote call then
unwinds to `switchInt(flag) -> drop(r) -> drop(rate)`, while the parse call unwinds to `drop(rate)`. LLVM removes
the dead `drop(r)` but keeps two landing pads, which leaves the `jmp`. Every form tried that keeps `r` out of the
vote call's cleanup loses its lifetime markers, and stack colouring then lays the frame out differently (683 B or
716 B, frame 0x128). The forms tried were `forget`, `ManuallyDrop`, moving `r` in both arms, scoping `r` in a
block before the vote, and a non-`Copy` Ok newtype. The full grids, about 100 spellings, are in ignored `work/`
scratch only.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3924-validator-stream-inner/verify.py   # ~15 s
```

It rebuilds twice (`cargo +1.95.0 --offline --locked`, empty `CARGO_HOME`) and requires identical images. It
requires the documented 714 B / one-instruction residual for each copy and rejects a single-bit corruption at
every node instruction start (447 controls). `offline.log` is the raw output. `#![forbid(unsafe_code)]` is not
applicable: the external contracts need `unsafe extern` and `#[no_mangle]`.
