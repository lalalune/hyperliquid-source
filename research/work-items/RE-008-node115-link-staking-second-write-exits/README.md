# RE-008: What can interrupt the second link-staking write in node #115?

- Component ID: `staking` (issue #3928). The call sites belong to `action-dispatch`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (105,896,032 bytes).
- Source commit: repository base `2843bd172`; the work started at `fdc5f7f63`.
  No reference source was used.
- Claim status: references, call targets, relocations, LSDA rows, instruction
  bytes and `Location` records are observations. Labels such as
  `handle_alloc_error`, "compact" or "tree" name observed roles. Statements
  about what the second write can execute are inferences. Cleanup-pad effects
  and the handling of a caught panic are unresolved.
- Scope: the finalize core `0x469fe90`, its relationship writer `0x3ce1080`,
  and the writer's complete static call closure. Also covered: the
  allocation-failure and panic routes that closure reaches, and every
  statically resolved unwind path from the finalize core to the first frame
  that catches. Out of scope: allocator internals, drop glue in cleanup pads,
  code that runs after a catch, signal handlers, execution, and any Rust
  implementation change.

Earlier packets establish the normal paths. `RE-010-link-staking-path-115`
covers the rejections before any write and the two finalize writes: first
`B -> (1, A)`, then `A -> (2, B)`. Here `B` is the payload user, whose pending
row must name the caller, and `A` is the caller.
`RE-010-node115-staking-finalize-unwind-boundary` shows that no conditional
branch, return or landing pad lies between the two calls.
`RE-010-node115-link-staking-wrapper` places the map at exchange `+0x40a0`.
`RE-009-node115-rmp-staking-link-root` identifies that field as the
checkpoint's `exchange.staking_link_tracker.user_to_staking_link2`. This packet
asks what happens if the second write does not return.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and NumPy 2.3.5:

```sh
p=research/work-items/RE-008-node115-link-staking-second-write-exits
python3 -B "$p/verify.py"                 # about 30 s, 2.6 GB peak RSS
python3 -B "$p/set_hook_control.py"       # optional: needs rustc 1.95.0
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`verify.py` first checks the target's size and digest. It parses `.eh_frame`
with `tools/fde_extents.py`, decodes each function from its FDE start with
Capstone, and reads `.rela.dyn`, `.rela.plt` and `.dynsym` directly. It
re-derives every result below and compares the output with `records.json`
(`--write` regenerates that file). It then applies six in-memory corruptions
with the digest check bypassed, plus a one-byte change with the check on, and
requires each to be rejected. The target is never executed or emulated.

The reference census scans every `.text` position `p` for a 32-bit field where
`VA(p) + 4 + tail + int32(p)` equals the target. Here `tail` is 0, 1, 2 or 4
bytes of trailing immediate. A hit counts only if the instruction decoded from
the enclosing FDE start covers `p` and its rel32 or RIP-relative operand
resolves to the target. The census also lists every `R_X86_64_RELATIVE` word
whose addend is the target, and every confirmed instruction that reads such a
word. Addresses built by any other arithmetic are not covered.

`Location` records are 24-byte `(RELATIVE file pointer, length, line, column)`
values whose file name ends in `.rs`. The records shorten file names:
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/` becomes `<rustc>/`, and
everything up to `/z_vendor/` becomes `<vendor>/`.

## Evidence

All addresses are linked ELF virtual addresses. Ranges are end-exclusive.

### Entry census

| Target | Static references (complete for the census method) |
| --- | --- |
| finalize core `0x469fe90` | one word, GOT `0x64e7a80`, called at six sites: `0x2c1d3a8` (FDE `0x2c1d070`), `0x2cf8e45` (`0x2cf8e00`), `0x54f5d28` (`0x54f56c0`), `0x552c638` (`0x552bfd0`), `0x58c0725` (`0x58c06e0`), `0x58c0815` (`0x58c07d0`) |
| request core `0x469fa60` | one word, GOT `0x64e7f20`, called at three sites: `0x2c787ac` (`0x2c78640`), `0x5611b8c` (`0x5611a20`), `0x5611d3c` (`0x5611bd0`) |
| relationship writer `0x3ce1080` | three rel32 calls only: `0x469fe49` (request core), `0x46a0288` and `0x46a02b6` (finalize core) |

Only the two link-staking cores use the writer. Earlier packets mapped two of
the six finalize entries, `0x2c1d070` and `0x58c07d0`. The other four
(`0x2cf8e00`, `0x54f56c0`, `0x552bfd0` and `0x58c06e0`) reach the same
two-write core. At all nine core and writer call sites, the covering LSDA row
has no landing pad (`none`) or the function has no LSDA.

### The writer

The writer is the `L1Map` insert. Its own panic at `0x3ce1565` passes the
message `Out of bounds access` and the Location
`base/src/l1_map/entry.rs:64:17` (`0x647dc88`). These instruction windows are
checked byte for byte:

| Window | Instructions | Meaning |
| --- | --- | --- |
| `0x3ce10a3..0x3ce10c5` | `neg` of word 0, which sets OF only for `0x8000000000000000`; `cmp` of `[map+0x18]` with `0x20`, `setb`; `jne` past the conversion | a tree with fewer than 32 rows is converted by `call 0x3dc74f0` at `0x3ce1145` |
| `0x3ce1208..0x3ce1229` | `call 0x4559130`; `rax != 0`; `cmp` of `[map+0x18]` with `0x40`, `setae`; `je` past | a non-zero search result (a miss, in the repository's `L1Map` model) with 64 or more rows takes the tree-building path |
| `0x3ce1229..0x3ce126f` | copy the 32-byte compact header to the stack; store `cap 0, ptr 1, head 0, len 0` into the map; `call 0x3892d40` | the rows are moved out, and the map stays empty while the tree is built |
| `0x46a028d..0x46a02b6` (finalize core) | `mov`, `movups` and `lea` only; stages `(2, B)` and the second call's arguments | nothing runs between the two writes |

The writer's LSDA row at the tree-building call `0x3ce126a` has no landing pad.
The writer makes seven direct internal calls: `0x3ce1145` -> `0x3dc74f0`,
`0x3ce11c6` -> `0x3909130`, `0x3ce1208` -> `0x4559130`, `0x3ce126a` ->
`0x3892d40`, `0x3ce1317` -> `0x4546140`, `0x3ce13a6` -> `0x3909130`, and
`0x3ce1517` -> `0x370caf0`. Only the two calls to `0x3909130` have cleanup
rows.

### The writer's closure

The closure follows rel32 calls and jumps, RELATIVE GOT calls, and register
calls resolved by a flow-sensitive register-value pass. From `0x3ce1080` it
covers 21 functions and 19,143 bytes; `records.json` holds a SHA-256 for each
body. It stops at five allocator entries, at `memcmp`, `memcpy`, `memmove` and
`_Unwind_Resume@plt`, and at the failure entries below. All 36
register-indirect transfers resolve. These are 35 calls plus the tail jump at
`0x457329d`, and they go to `memcmp` (20), `memmove` (10), `memcpy` (4) or the
allocator release entry `0x635de30` (2).

The closure has 193 transfer sites. Their covering rows are 97 `none`, 68
with no LSDA, 23 cleanup, 3 filter and 2 uncovered. No row catches. All
filter and uncovered rows are in `0x3dc74f0`. The landing pads of its three
filter rows, `0x3dc7726`, `0x3dc7758` and `0x3dc77ab`, each call the
non-unwinding `panic_in_cleanup`.

| Writer call (callee) | Unwinding panic sites (Location or message) | Allocation-failure sites |
| --- | --- | --- |
| writer itself | `entry.rs:64:17`, `Out of bounds access` | 0 |
| `0x3ce1145` (`0x3dc74f0`, tree to compact) | none of its own; it also reaches `0x3909130` | 3 `raw_vec` |
| `0x3ce11c6`, `0x3ce13a6` (`0x3909130`) | 2 `unwrap` (`btree/navigate.rs:600:48` and `:198:39`) | 0 |
| `0x3ce126a` (`0x3892d40`, compact to tree) | 7: `btree/node.rs` `len > 0` (367:9), `old_left_len >= count` (1538:13), `idx < CAPACITY` (698:9), `unwrap` (240:77); `sort/stable/quicksort.rs:77:31` (formatted panic) and `:71:23` (slice index); `panic_on_ord_violation` | 4 `handle_alloc_error`, 3 `raw_vec` |
| `0x3ce1317` (`0x4546140`, VecDeque code) | 1: `vec_deque/mod.rs:2431:9` (formatted panic) | 1 `raw_vec` |
| `0x3ce1517` (`0x370caf0`, B-tree code) | 10: `btree/node.rs` `idx < CAPACITY` (670:9, 698:9), `edge.height == self.height - 1` (694:9), `edge.height == self.node.height - 1` (1027:9), `src.len() == dst.len()` (1876:5), slice index (1232:35 twice, 1299:36); `unwrap` (`map/entry.rs:416:46`, `node.rs:240:77`) | 4 `handle_alloc_error` |

In total there are 21 unwinding panic sites and 15 allocation-failure sites:
8 call `0x141e251` and 7 call `0x141e264`. Every unwinding site except
`panic_on_ord_violation` passes a Location. Each such Location is in the Rust
1.95.0 B-tree, VecDeque or stable-sort sources, or in `entry.rs`.
`panic_on_ord_violation` takes no Location.

### Allocation failure aborts

`0x141e264` sends a zero first argument to `0x141e280` (the `capacity
overflow` panic) and any other value to `0x141e251`. From there the chain is
fixed: `0x141e251 -> [0x64df6a8] 0x5c827a0 -> [0x64ec700] 0x5c9af00 ->
[0x64ec5d0] 0x5c78370 -> 0x5c81140`. At `0x5c81140` the code loads the word at
`0x64fffb8`, which is in `.bss`, through GOT `0x64ec698`. It substitutes
`0x5c9ad9a` when the word is zero and calls the result. It then calls
`[0x64e02e8] 0x5c9b050 -> 0x5c9fd70 -> [0x64ec518]`, which is `GLOB_DAT abort`.

The hook word has exactly two references: its GOT word and the single load at
`0x5c81140`. Nothing stores to it, so it keeps its zero `.bss` value and the
default hook `0x5c9ad9a` always runs. The binary contains that hook's messages
`memory allocation of` and `skipping backtrace printing to avoid potential
recursion`. The hook transfers only to helpers that are not panic or
allocation-failure entries, and to `_Unwind_Resume` from its own cleanup pad.
It then returns. Every allocation failure in the writer closure therefore ends
in `abort()`, unless one of those helpers panics (not analysed).

### Panics unwind with the default hook

`panic_fmt` `0x1680e80` stores word 1 (`can_unwind`) at `0x1680e9c` before it
calls `[0x64e1f30] 0x5c826c0`. The non-unwinding entry `0x1680d00` stores byte
0 at `0x1680d1c`. The 52-byte message `cannot modify the panic hook from a
panicking thread` does not occur in the target. `set_hook_control.py` built
three programs with rustc 1.95.0 (`59807616e`), the compiler whose `/rustc/`
source paths appear in #115. The message is present when a program uses
`set_hook` or `take_hook`, at opt-level 3 with or without fat LTO. It is
absent otherwise (`set-hook-control.log`). We infer that #115 never replaces
the default panic hook.

### What the second write can execute

The first write targets `B`, which already has a row, so it overwrites an
existing value. It converts the map only when the map is a tree with fewer
than 32 rows. Afterwards the map is either compact or a tree with at least 32
rows, and nothing runs before the second call. The second write therefore never
calls `0x3dc74f0`. For `A` it can do one of four things:

- overwrite `A`'s existing tag-0 row;
- insert into a compact map with fewer than 64 rows (`0x3ce1317`);
- build a tree from a compact map with 64 or more rows (`0x3ce126a`);
- insert into a tree (`0x3ce1517`).

These are inferences from the guards above, the callees' Locations and the
finalize preconditions.

### Unwinding from the finalize core

The search starts at the finalize core and follows callers level by level. It
visits 70 functions and 102 call edges. It stops once every statically
resolved path reaches a catching row or a function whose only references are
`.data.rel.ro` words. Such a root has no static callers. The covering rows are
62 cleanup, 34 `none`, 3 with no LSDA and 3 catches. In each catching row the
first action record has filter 1 and a null type entry, which
`rust_eh_personality` treats as a catch-all (`catch_unwind`). No catching or
filter row lies on the paths below those frames.

| Finalize entries | First catching frame or data-word root | Shortest chain (function at call site) |
| --- | --- | --- |
| `0x2c1d070`, `0x2cf8e00` | `0x2b1df60` (tokio `runtime/blocking/task.rs`, `node/src/startup.rs`); call `0x2b1e3ee`, pad `0x2b1f26b` | `0x2c1d070@0x2c1d3a8`, `0x2bda7c0@0x2bdab7c`, `0x27048a0@0x2704c0c`, `0x231bf90@0x231c058`, `0x2d23610@0x2d23819` (`l1/src/abci/engine.rs`), `0x2774590@0x27745e0`, `0x2b1df60@0x2b1e3ee` |
| `0x54f56c0`, `0x58c07d0` | rayon-core job frames `0x565dd80` (pad `0x565dfba`) and `0x56696e0` (pad `0x5669999`) | `0x54f56c0@0x54f5d28`, `0x54a3a00@0x54a3dbc`, `0x5605ee0@0x56092d9`, `0x54897e0@0x5489ea6`, `0x5a04e40@0x5a055b0` (`engine.rs`), `0x56185e0@0x5618630`, `0x5443930@0x54439ad` (`node/src/node.rs`), then `0x565dd80@0x565de5a` or `0x56696e0@0x56697b8` |
| same | root `0x5a34440` (word `0x64b8a18`; tokio multi-thread worker, `node/src/node.rs`) | as above up to `0x56185e0`, then `0x59ec200@0x59ec2a8`, `0x4fcac10@0x4fcae48`, `0x4f152a0@0x4f1532c`, `0x4e47900@0x4e47a7c`, `0x5a34440@0x5a34f0d` |
| `0x552bfd0`, `0x58c06e0` | root `0x2a92960` (word `0x64471b8`) | `0x552bfd0@0x552c638`, `0x54a2f90@0x54a334c`, `0x5601e50@0x56052ea`, `0x5486720@0x5486d62`, `0x5a06600@0x5a06db6` (`engine.rs`), `0x56186c0@0x5618710`, `0x4fcb590@0x4fcb795`, `0x4f122c0@0x4f1234c`, `0x5a6e1e0@0x5a6ea10` (`node.rs`, std `sys/thread/unix.rs`), `0x2a92960@0x2a929ba` |

The 62 cleanup pads run drop glue that was not analysed. Some functions on
these chains reference `base/src/bucket_guard.rs` and
`l1/src/simulate_panic.rs` (`records.json`, `chain_function_files`), so a guard
that restores state during unwinding is not excluded.

## Implementation and comparison

No Rust code changes. The existing `node115-link-staking-state` transition
already performs the two writes in the same order. With stable Rust's default
out-of-memory handling, a failed allocation aborts there as it does in #115.
No byte comparison is claimed.

## Results and limitations

- An allocation failure during either write calls `abort()`. Once
  `B -> (1, A)` is stored, the writing thread runs no further code without
  also storing `A -> (2, B)`, so this process cannot serialize the
  intermediate state. Signal handlers and concurrent readers are outside this
  static scope.
- Between the writes, an unwinding panic can come only from the 21 panic
  sites above or from the capacity-overflow branch of the `raw_vec` failure
  sites. Their Locations and messages are std B-tree, VecDeque and stable-sort
  checks, plus the `entry.rs` bounds check. Whether each is unreachable from
  valid states was not checked site by site.
- If one fires on the tree-building path, the writer has already emptied the
  map. Neither the writer nor the finalize core has a landing pad for that
  call. Unless a cleanup pad further up restores state, the map loses all its
  earlier rows, including `B -> (1, A)`. On the other paths, the map's state
  after a panic was not determined. Unwinding then reaches the tokio
  blocking-task frame, a rayon job frame or one of the two trait-object roots.
- Not established: the effects of the cleanup pads; how a caught panic is
  handled (tokio `JoinError`, rayon `resume_unwinding`); the indirect callers
  behind `0x64b8a18` and `0x64471b8`; aborts inside the allocator; and
  references formed by arithmetic other than rel32, RIP-relative or RELATIVE.
- No progress gate is requested.

Next question: which code consumes the result of the blocking task polled by
`0x2b1df60`? Does it propagate `JoinError::Panic` (process exit), or carry on
with the mutated exchange?
