RE-007-i3920: query lookup guard before the 0x2a89500 hand-off (node #115 0x2a890d0), PARTIAL
=============================================================================================

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue 3920 (dex-registry
part list, shape `4d6bf6730f`). Independent Rust under MIT.

Superseded: `RE-010-node115-exchange-backstop-withdraw-2a890d0` matches this function and its two copies. The registered row
now points there; this packet stays as the record of the earlier candidate.

Result
------

One window, registered as an **unmatched same-extent candidate** (not a match). The rebuild has the node's length and the same
call/GOT fields, but bytes differ outside relocations.

| Window | Bytes | Raw equal | Differ outside relocations | Instruction lines differing | Component |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x2a890d0..0x2a892ea` | 538 | 438 | 78 | 17 of 120 | exchange |

Build: rustc 1.95.0, opt-level 3, codegen-units 16, thin LTO, overflow checks, `-C llvm-args=-import-instr-limit=50`, prefixed
jemalloc. The import limit is kept from the pdi-refresh harness; for this function it makes no difference (control). Every number here is in `offline.log` (clean build, `--write`, `--verify --rebuild`, `--verify`, `--idiff`,
`negative.sh`).

What still differs (`build.py --idiff`):

1. Branch order of the rejection test. #115 computes `v != big.x` first, then tests the Big flag byte (+0x110), then
   `and al,r12b` (Option tag). The rebuild tests the mismatch before the flag. In the rebuild's IR the test is
   `select(mismatch, true, flag)`; with a plain `bool` field the flag is a `trunc`, which InstCombine ranks below the
   mismatch, so the bool can never come first. Every source spelling that tests the flag first (13 tried: `||`, `|`, helper
   methods, `Result` helpers, tuple matches, `u8 != 0`, a 3-variant enum) gives a different, 551 B block structure.
2. Drop path of Big's L1Map: #115 negates a copy in rax and keeps the capacity in rcx (so it can set `al = 0xc` before the
   empty-deque `jae`); the rebuild swaps the two registers and shares one `mov al,0xc`.
3. One loop-alignment nop has a different encoding (a consequence of 1 and 2).

The six relocated fields: +0xa6 call 0x27622f0 (lookup, 630 B, owners.tsv lead exchange, not registered), +0xde/+0xfe GOT
memcpy, +0x14b call 0x2a89500 (hand-off, 2816 B, not registered), +0x1d3 GOT sdallocx, +0x207 call 0x2444fa0 (btree IntoIter
dying_next, registered rust-alloc dependency window).

Observations (binary)
---------------------

- Arguments: rdi = pointer to a 0x20-byte context { +0: &mut state, +8: 20-byte address }, rsi = id, rdx/rcx = an
  `Option<u64>` (tag, value). The function returns a one-byte code in al: 0x11 is Ok (so the code enum has 17 variants
  0..0x10), 0xc is the rejection, and an error from the lookup is passed through.
- `Some(0)` returns 0x11 before the prologue.
- A 0x60-byte query is built on the stack: Option at +0, a 16-byte value with qword tag 3 at +0x10, &state+0x80 at +0x20,
  &state+0x6c8 at +0x28, id at +0x30, a null pointer-sized field at +0x38, 12 bytes copied from state+0x60 at +0x40, and the
  address at +0x4c. The lookup 0x27622f0(out, &state+0x670, &query) reads the same offsets (it calls GOT 0x64e6498 with the
  address when the +0x38 field is null).
- The lookup returns a 0x118-byte `Result<Option<Big>, Code>`: tag 0/1 = Some (Big's first word), 2 = None (returns 0x11), 3 =
  Err (code byte at +8). Big is moved twice (0x10f-byte memcpy to a temporary and back), then the tag and byte are stored.
- Rejection when the byte at Big+0x110 is nonzero, or when the Option is Some(v) with v != Big+0x108. Rejection drops Big's
  L1Map at +0xb0 inline (VecDeque of 40-byte entries: sdallocx(ptr, cap*40, 0); BTreeMap: IntoIter drained through 0x2444fa0)
  and returns 0xc.
- Otherwise 0x2a89500(state, &ctx.address, id, 3, &big, 0) and 0x11.
- Callers: 0x2a8c5c8, 0x2a8c7a1, 0x2a8c9f2 (in 0x2a8be00, owners.tsv lead exchange) and 0x2c3207e (in 0x2c31c70, owners.tsv
  proved exchange, `l1/src/exchange/impl_trading.rs:747`). The window is therefore attributed to **exchange**, although the
  part list allocated it to dex-registry by address. The copies 0x559ff80 and 0x55a01a0 (same shape) are not registered here.

Inferences (codegen-constrained, not proven source text)
--------------------------------------------------------

- The function is a method on a context that holds `&mut State` and the address; the address is passed to the hand-off by
  value without a copy (the incoming pointer is forwarded).
- The query is a temporary in the call expression (`lookup(&st.sub, &Query { .. })?`); as a `let` binding its slot cannot be
  shared with the drop path and the body grows to 573 B (negative control).
- The query's fields are stored in declaration order: id, tag-3 value, Option, the two references, the null field (as declared
  in the harness). Other declaration orders move the stores.
- `let Some(big) = ...? else { return Ok(()) };` followed by a plain `let big = big;` move gives the node's order of the
  second memcpy and the tag/byte stores; without the rebinding the stores come first.
- A second never-inlined `BTreeMap<u64, [u64; 4]>` consumer keeps the map drop inline (shared finding), and a second caller of
  the hand-off keeps its constant side/mode arguments (else IPSCCP drops them).
- Names, the state layout outside the offsets read, the query field types (except sizes and order), the code enum and the
  stand-in bodies of the lookup and hand-off are inventions of the harness and get no credit.

Unknowns
--------

- The real type of the flag at Big+0x110 and the source form that makes LLVM test it first.
- The names and semantics of the lookup 0x27622f0 and the hand-off 0x2a89500.

Files and checks
----------------

```sh
python3 -B research/work-items/RE-007-i3920-pdi-lookup-guard-partial/build.py --verify
python3 -B research/work-items/RE-007-i3920-pdi-lookup-guard-partial/build.py --idiff
bash research/work-items/RE-007-i3920-pdi-lookup-guard-partial/negative.sh SCRATCH_DIR
python3 tools/run_tests.py --only tests/test_pdi_lookup_guard_115.py
```

`build.py --verify` fails if the stored body ever becomes relocation-qualified (then the candidate label must go) and
`--rebuild OBJDIR` checks that a fresh save-temps build gives the stored body.
