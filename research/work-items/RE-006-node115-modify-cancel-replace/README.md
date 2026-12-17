# RE-006: #115 modify operation joins book removal (reason 2) to re-placement through ring append and shared insert

- Component ID: `orderbook` (issue #3915, RE-006 book transitions).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: analysis base `c11e06ce6e7d960305f5fbcb99dfb28c61a6df70`.
  No upstream source exists; independent static analysis only.
- Claim status: **observation** for decoded instructions, call edges, relocated slots,
  location records, literals and CFG walks. **Inference** for role names ("cancel",
  "place", "journal", "perp", "spot"), marked where used. Unresolved items are listed at the end.
- Scope included: the three copies of the single-modify operation, their removal → journal
  hand-off → re-placement → refetch sequence and its disabled crossed-check call, the failed
  re-placement branch that cancels the removed order's linked oids with reason 2, the binding of each removal to the
  unlink twins and of each re-placement to `insert_order`, the ring-append twins and the
  shared-insert twins, journal element-size pairing, both book fetch contracts, and the reason
  bytes that distinguish modify from the post-match cancel loop.
- Scope excluded: internals of the lookup, conversion, placement, consumer and post-place
  routines; matching; event serialization; runtime behaviour; Rust changes (none in this
  packet). No progress gate changes.

## Reproduce

From the repository root, with the LFS target materialized:

```sh
python3 research/work-items/RE-006-node115-modify-cancel-replace/verify.py
(cd research/work-items/RE-006-node115-modify-cancel-replace && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Run with Python 3.12.3, Capstone 5.0.7 (the verifier requires that exact version) and NumPy
2.3.5. NumPy is optional; a pure-Python fallback runs the censuses much more slowly. The run takes
about 45 s.
`verify.py` authenticates the whole-file SHA-256 and reads eh_frame through
`tools/fde_extents.py`. It decodes every listed FDE body from its start and checks FDE extents and
body SHA-256 values. It re-derives every record and requires `verification.json` to equal the run's
summary byte for byte (`--write` regenerates it). Six short cancel wrappers are interpreted by the
shared offline interpreter `tools/x86_115.py`, which decodes the pinned bytes and stubs every
outgoing call. Nothing from the target is executed natively, and nothing touches the network.

## Evidence

Coordinates are ELF virtual addresses. `records.json` holds:

- 77 FDE identities (305,785 bytes);
- 98 direct calls, 8 relocated-slot calls and 4 import (`memcpy`) calls;
- 296 instruction facts, 15 location records and 1 literal;
- 35 whole-`.text` caller censuses and 3 codegen twin pairs;
- 38 CFG walks, 50 all-path reaching-definition rows and 6 reciprocal-division checks;
- 4 mode-gated bodies with their whole-`.text` reference censuses, and 1 panic-template reference
  census;
- 4 frame-slot write censuses and 6 interpreter runs.

### Entry (prior work credited)

`RE-010-node115-modify-result-handoff` and `RE-010-node115-batch-modify-continuation` establish
that single `modify` (`0x54f4c8c`) and `batchModify` rows (`0x5862da3`) call `0x555f0d0`. The
arguments are RDX = 20-byte identity, RCX = 24-byte key lane, R8 = 56-byte order lane and
R9B = flag byte. The census confirms three direct callers for each copy:

- `0x555d440`: callers `0x5208807`, `0x551af2c` and `0x58654d3`.
- `0x555f0d0`: callers `0x52088e7`, `0x54f4c8c` and `0x5862da3`.
- `0x2c26ca0`: callers `0x2702c23`, `0x2939d57` and `0x2c0a383`.

Row wrappers `0x52087b0` and `0x5208890` (218 B each) split an 80-byte row. The 24-byte key goes
to RCX and the 56-byte order to R8. Byte `+0x50` goes to R9. A result word of `0x1a2` maps to tag
`0x0e`; any other word maps to `0x0f`.

The CGU-B copies `0x555d440..0x555f0c1` and `0x555f0d0..0x5560d51` are 7,297 B with 1,207
instructions each. They differ in only 23 instructions. Each difference is a callee choice or an
exchange-field displacement shifted by `+0xb70`, for example `0x3ae0`/`0x3ae8` versus
`0x4650`/`0x4658`. The fetch twins `0x55e9f00`/`0x55e9dd0` and `0x5af06d0`/`0x5af0640` differ
only in the same `+0xb70` displacement.

At entry, R12 = order, R14 = identity (user) and R15 = exchange. Slot `0x64e5b38` resolves to
`0x46aac00`, which classifies the order's asset dword `[r8+0x20]`:

- Result tag 1 selects **arm Y**, which also requires byte `[r15+0x42ac] == 0`. Otherwise the
  operation fails with error word `0x108`.
- Any other tag selects **arm X**.

### Arm X: perp-dex books, journal element `0x2b8`

1. Conversion `0x517a670` produces a key qword at `[rsp+0x60]`. Without an intervening write, RDX
   stores that key into the order copy at `[rsp+0x538]` and into the slot at `[rsp+0x10]`.
2. Book fetch `0x55e9f00(out, exchange, key)` returns `{Vec{cap 0, ptr 8, len 0}, book, exchange}`:
   - It splits the key: `dex = key / 10000` and `local = key - 10000*dex`. The constant
     `0x346dc5d63886594b` with a total shift of 75 is exact for every u64 key; the verifier checks
     this arithmetically. It also pins the operands: `movabs rcx` (`0x55e9f10`), `mov rax, rdx`
     (`0x55e9f1a`, RDX = the key argument, unwritten from entry), `mul rcx`, `mov r12, rdx`,
     `shr r12, 0xb` (`0x55e9f1d..0x55e9f23`), with no intervening write; likewise in the twin
     `0x55e9dd0`.
   - It bounds `dex` by `[exchange+0x3ad0]`. The failure path unwraps with the location
     `l1/src/dex_registry/perp_dex.rs:34:33`.
   - It bounds `local` by the dex entry's length at `+0x10`. That failure path reports
     `l1/src/books.rs:19:47`.
   - It computes `book = [exchange+0x3ac8 + 0x200*dex + 8] + 0x120*local`.
3. Lookup `0x58f9900(out, book, &user, key_lane, flag, &new_order)` returns a tag in RCX.
   - Tag 3 takes the error branch.
   - The tag is spilled to `[rsp+0x18]`.
   - A tag of 2 skips the removal (`0x555dcbe`/`0x555dcc2`).
4. Removal `0x58e2a80` is called at `0x555dce0` with:
   - book = R12, a lookup-result qword `[rsp+0x30]` (inferred oid), user = `[rsp+0x20]` and
     exchange = R13;
   - R8 = `&journal` (the fresh Vec moved to `[rsp+0x2b0]`);
   - **R9D = 2**.

   The removal reaches unlink `0x58dff20` at `0x58e3174`.
5. The journal moves to `[rsp+0x30]`. Consumer `0x593a7a0(&journal, key/10000, exchange)` is
   called at `0x555dd26`. That consumer contains `l1/src/dex_registry/clearinghouses.rs:17:33`.
   The quotient is `movabs r12, 0x346dc5d63886594b` (`0x555dcfa`), `mov rax, [rsp+0x10]`,
   `mul r12`, `mov rbp, rdx`, `shr rbp, 0xb` (`0x555dd04..0x555dd14`, branch-free).
6. Placement `0x5593810` is called at `0x555df7a` with:
   - out = `[rsp+0x190]`, exchange, `&user`, 0, R8 = `key/10000` and `&[rsp+0x270]=2`;
   - a stack argument pointing to the order at `[rsp+0x30]`, whose key field `[rsp+0x58]` and the
     R8 dividend are both RCX reloaded from `[rsp+0x538]` (walk with RCX protected). R8 is
     `mov rax, rcx`, `mul r12`, `mov r8, rdx`, `shr r8, 0xb` (`0x555debd..0x555dec6`). On every path
     into the MUL, the only definition of R12 is the constant load at `0x555dcfa` (reaching row; twin
     `0x555fb50` ← `0x555f98a`). This includes the tag-2 and empty-result arm through `0x555dd46`.

   The placement routine contains `clearinghouses.rs:11:29`. The chain continues
   `0x5593810 → 0x559c760 → 0x58fc770 → 0x5901dd0` (insert_order) `→ 0x5911890` (ring append a)
   `→ 0x58df360` (shared insert; sites `0x59119d1` and `0x5911a3f`).
7. A refetch with the unchanged slot `[rsp+0x10]` yields the book in `[rsp+0x28]`.
   - The fresh Vec's capacity is 0, so the deallocation at `0x555e062` is skipped.
   - The walk takes result word `0x1a2` (ok) and result flag bit `+0x59` set; a clear flag
     branches to `0x555e29d`, which is not followed here.
   - When the tag is not 2, `0x58f87f0(book, &user, result+0x40, &copy)` runs.
   - Then `0x58e8970(book, 0)` is called (`xor esi, esi` at `0x555e0e3`). Its body contains the
     `mod.rs:1153:17` crossed-book panic. Its gate `test esi, esi; je 0x58e9d51` sends mode 0
     straight to the epilogue, so this call does nothing (see "Crossed-book check is disabled"
     below).

### Arm Y: book table at `exchange+0x3ae0`, journal element `0x2c8`

- **Trigger orders.** If conversion-result byte `+0x21` (inferred order kind) is not 2, the
  operation branches to an error path that builds word `0x104` with the 22-byte literal
  `Placing trigger orders`.
- **Book selection.** The key index (spilled to `[rsp+0x18]`) is bounded by `[r15+0x3ae8]`, which
  reports `books.rs:19:47`. Then `book = [r15+0x3ae0] + 0x120*key`, and a fresh
  `Vec{0, 8, 0}` is built at `[rsp+0x350]`.
- **Lookup and removal.** Lookup `0x58f9270` returns the tag, which is spilled to `[rsp+0x10]`.
  Removal `0x58e1f40(book, oid, &user, exchange, &journal, R9D = 2)` is called at `0x555e669` and
  reaches unlink `0x58dfbc0` at `0x58e25cc`.
- **Consumer.** `0x593cad0(&journal, exchange)` is called at `0x555e697`.
- **Placement.** `0x5af0be0` is called at `0x555e822`; it contains `l1/src/spot_meta.rs:590:25`.
  The chain continues `0x5af0be0 → 0x5591ce0 → 0x5af3990 → 0x58fe4d0 → 0x5905cf0 → 0x5911b30`
  (ring append b) `→ 0x58df790` (shared insert).
- **Refetch.** `0x5af06d0(out, key, exchange)` uses the same table formula and returns
  `{Vec{0, 8, 0}, book, exchange}`.
- **Final gates.** The same result-word, flag and tag gates apply. Then `0x58f8d30` runs, followed
  by the disabled crossed-check call `0x58e74c0(book, 0)` (`xor esi, esi` at `0x555e912`).

### The twin and the CGU-A copy

The `0x555f0d0` twin uses removal `0x58e36c0` (unlink `0x58dff20` at `0x58e3db4`) and removal
`0x58e1400` (unlink `0x58dfbc0` at `0x58e1a8c`). Its placement chains are:

- `0x5591630 → 0x559d110 → 0x5900070 → 0x5909b30 → 0x5911890`.
- `0x5af0760 → 0x558bb80 → 0x5af2180 → 0x58fabd0 → 0x590da50 → 0x5911b30`.

The CGU-A copy `0x2c26ca0` has the same `cmp rcx,2; je` guard and passes **R9D = 2** at
`0x2c2755e` and `0x2c27f13`. These reach the inline-unlink bodies `0x23ce3e0` and `0x23d0600`,
which contain `book_orders.rs:137:44` and `145:44`. It places through
`0x2c3a010 → … → 0x23ebea0 → 0x23cd2d0` and `0x22e7ad0 → … → 0x23f0a80 → 0x23cd700`. Its crossed
checks are `0x23d4790` and `0x23d76c0`, called with mode 0 at `0x2c2798c` and `0x2c281bb`. CGU-A coverage is limited to call edges, the guard and the
reason immediates; no CFG walks were recorded for it.

### Failed re-placement: the removed order's linked oids are cancelled with reason 2

Both arms branch on the placement result word. Arm X tests `cmp word [rsp+0x2e0], 0x1a2` and
`jne 0x555e141` (`0x555e025`/`0x555e02f`). Arm Y tests `[rsp+0x190]` and `jne 0x555e970`
(`0x555e85d`/`0x555e867`). On failure each arm continues as follows; addresses are given as
X / Y.

1. **Tag test.** The lookup tag is re-tested: `cmp dword [rsp+0x18], 2` / `cmp dword [rsp+0x10], 2`
   (`0x555e1a5` / `0x555e9d7`). Tag 2, where no removal happened, skips to the consumer.
2. **Copy.** Otherwise `memcpy(rsp+0x5d8, rsp+0x448, 0xb8)` copies the lookup result (`0x555e1c1` /
   `0x555e9f3`). The call goes through the `GLOB_DAT memcpy` slot `0x64df508`.
3. **Linked cancel.** Then `0x58ed7a0` / `0x58ed660` is called at `0x555e1f0` / `0x555ea27` with:
   - RDI = the refetched book (R13 from `0x555e001`, or RBP from `0x555e839`);
   - RSI = the user identity copy `rsp+0x150`;
   - RDX = `[rsp+0x28]`, the entry key-lane pointer, which the callees never read;
   - RCX = the copy;
   - R8 = the refetched exchange (R12 from `0x555e006` / `0x555e83e`);
   - R9 = the refetch journal (`rsp+0x270` / `rsp+0x170`).
4. **Consumer.** The refetch journal is moved to `rsp+0x190` / `rsp+0x210` and consumed: by
   `0x593a7a0(&journal, key/10000, exchange)` at `0x555e226` (RBP is the quotient from `0x555dd14`)
   or by `0x593cad0(&journal, exchange)` at `0x555ea5a`.

Walks protect each argument register from its pinned definition to the call. They also protect
RBP, R12 and R13 from the cancel or refetch through the failure branch. The tag re-tests agree
with the skip-removal tests (`0x555dcc2`/`0x555dd3a` and `0x555e637`/`0x555e6a0`).

The walks follow one path. Reaching-definition rows cover every path: for each register argument
of the failed-placement calls, they list every definition that reaches the use on any path from
the FDE start. In both copies, each set has exactly one member, the pinned definition named above:

| Use (copy / twin) | Register | Only definition (copy / twin) |
| --- | --- | --- |
| first consumer `0x555dd20` / `0x555f9b0`, failure consumer `0x555e220` / `0x555feb0` | RBP | quotient `shr rbp, 0xb` `0x555dd14` / `0x555f9a4` |
| X linked cancel `0x555e1ed` / `0x555fe7d`, X consumer `0x555e223` / `0x555feb3` | R12 | refetched exchange `0x555e006` / `0x555fc96` |
| X linked cancel book `0x555e1da` / `0x555fe6a` | R13 | `0x555e001` / `0x555fc91` |
| Y linked cancel book `0x555ea14` / `0x55606a4` | RBP | `0x555e839` / `0x55604c9` |
| Y linked cancel `0x555ea24` / `0x55606b4`, Y consumer `0x555ea57` / `0x55606e7` | R12 | `0x555e83e` / `0x55604ce` |

**Linked-cancel wrappers.** The wrappers loop over the copy's `Vec<u64>` (capacity `+0x30`, pointer
`+0x38`, length `+0x40`). For each oid they call a tree cancel with `(book, user, oid, exchange,
journal, R9D = 2)`. Then they free that Vec and the 32-byte-element Vec at `+0x58`/`+0x60`. All
five field loads of each wrapper are instruction facts. The interpreter runs all six copies with
counts that all differ:

- an oid buffer of capacity 3 (`0x1111`, `0x2222`, `0x3333`) and length 2;
- capacity 2 for the second Vec, and 1 in the word after its pointer (`+0x68`).

Each run gives exactly two cancels in order (`0x1111`, `0x2222`), then `dealloc(oids, 0x18)` and
`dealloc(extra, 0x40)`. The loop count therefore comes from the length, and both frees take their
size from the capacity. The arm Y copies pass a fresh 20-byte copy of the user per oid instead of
the user pointer.

| Copy | Wrapper (`mov r9d, 2`) | Called from | Tree cancel | Removal (site) |
| --- | --- | --- | --- | --- |
| X | `0x58ed7a0` (`0x58ed7f5`) | `0x555e1f0` | `0x58e0280` | `0x58e2a80` (`0x58e0694`) |
| Y | `0x58ed660` (`0x58ed6d7`) | `0x555ea27` | `0x58e06e0` | `0x58e1f40` (`0x58e0aec`) |
| twin X | `0x58ed8c0` (`0x58ed915`) | `0x555fe80` | `0x58e0fa0` | `0x58e36c0` (`0x58e13b4`) |
| twin Y | `0x58ed9e0` (`0x58eda57`) | `0x55606b7` | `0x58e0b40` | `0x58e1400` (`0x58e0f4c`) |
| CGU-A 1 | `0x23def70` (`0x23defce`) | `0x2c27aaa` | `0x23cdb30` | `0x23ce3e0` (`0x23cdf16`) |
| CGU-A 2 | `0x23df070` (`0x23df0e7`) | `0x2c282cc` | `0x23cdf70` | `0x23d0600` (`0x23ce383`) |

Each wrapper has exactly one direct caller.

**Reason forwarding in the tree cancels.** In each CGU-B tree cancel the reason byte goes R9D → EBP
(for example `0x58e028e`), is stored once to `[rsp+0x1c]` (`0x58e02d2`), and is reloaded into R14D
(`0x58e05f3`/`0x58e0618`). It then goes back into R9D for two calls:

- the self-recursion over the oid's own linked oids (`0x58e0653` → `0x58e0656`);
- the removal of the oid itself (`0x58e0691` → `0x58e0694`).

The frame-slot census shows that `[rsp+0x1c]` has exactly one writer in each of the four bodies. No
pointer below `rsp+0x20` is materialized, and only the prologue and epilogue adjust RSP. Three walks
in `0x58e0280` protect R14 from each reload to the recursion and to the removal.

Eight reaching-definition rows per body cover every path in all four bodies:

- R9 at `mov ebp, r9d` is the incoming argument (`entry`), and EBP at the store is that copy.
- The reason slot at each reload has only the store as its definition.
- R14 at both `mov r9d, r14d` has exactly the two reloads as its definitions.
- R9 at the recursion and removal calls has only the preceding `mov r9d, r14d`.

| Body | In / store | Reloads | Recursion move → call | Removal move → call |
| --- | --- | --- | --- | --- |
| x1 `0x58e0280` | `0x58e028e` / `0x58e02d2` | `0x58e05f3`, `0x58e0618` | `0x58e0653` → `0x58e0656` | `0x58e0691` → `0x58e0694` |
| y1 `0x58e06e0` | `0x58e06ee` / `0x58e072f` | `0x58e0a3e`, `0x58e0a5e` | `0x58e0aa9` → `0x58e0aac` | `0x58e0ae9` → `0x58e0aec` |
| x2 `0x58e0fa0` | `0x58e0fae` / `0x58e0ff2` | `0x58e1313`, `0x58e1338` | `0x58e1373` → `0x58e1376` | `0x58e13b1` → `0x58e13b4` |
| y2 `0x58e0b40` | `0x58e0b4e` / `0x58e0b8f` | `0x58e0e9e`, `0x58e0ebe` | `0x58e0f09` → `0x58e0f0c` | `0x58e0f49` → `0x58e0f4c` | CGU-A forwards
the same way through EBX / EBP (`0x23cdedf`/`0x23cdf13`, `0x23ce34a`/`0x23ce380`); only those call
edges are recorded.

The tree cancels have other callers, such as `0x5903b8c` in `insert_order`. Those callers are
outside this packet.

**Inference.** The tree cancel looks the oid up through `0x4ef4010` and copies that entry's own oid
list with `memcpy` (`0x58e0629`) before recursing. That reading of the lookup and the list's role
("linked" orders) is an inference and is not checked here.

### Crossed-book check is disabled in #115

Each of the four bodies that contain the `mod.rs:1153:17` panic opens with the same gate:

| Body | Gate (`test esi, esi` / `je`) | Epilogue target | Frame |
| --- | --- | --- | --- |
| `0x58e8970` | `0x58e8981` / `0x58e8983` | `0x58e9d51` | `0x308` |
| `0x58e74c0` | `0x58e74d1` / `0x58e74d3` | `0x58e88a1` | `0x308` |
| `0x23d4790` | `0x23d47a1` / `0x23d47a3` | `0x23d744a` | `0x358` |
| `0x23d76c0` | `0x23d76d1` / `0x23d76d3` | `0x23da37a` | `0x358` |

Each body starts with six pushes and `sub rsp, frame`. Each epilogue target starts a straight
`add rsp, frame`, `pop rbx/r12/r13/r14/r15/rbp`, `ret`. With ESI = 0, the body returns before it
touches anything but its own stack.

The whole-`.text` reference census covers rel32 operands, RIP-relative operands and relocation
addends. It finds exactly six references to the four entries, all direct calls:

- `0x555e0e5` and `0x555fd75` call `0x58e8970`;
- `0x555e914` and `0x55605a4` call `0x58e74c0`;
- `0x2c2798c` calls `0x23d4790`, and `0x2c281bb` calls `0x23d76c0`.

No relocation addend points at any of them. At each call site:

- the preceding instruction is `xor esi, esi`;
- no branch in the caller targets the call;
- the caller has no register-indirect jump.

The template `"book is crossed book="` (`0x43f060`, length byte `0x15`) occurs once in the file. Its
only references are `lea rdi` at `0x58e9dd5`, `0x58e8925`, `0x23d7582` and `0x23da4b2`, all inside the
four gated bodies, and no relocation addend points into it.

**The crossed-book assertion is therefore never evaluated on any #115 path.**

This corrects the wording inherited from `RE-006-node115-orderbook-closure`. That packet says the
`:1153:17` location is "enforced by `Book::is_crossed` & `Book::assert_not_crossed`", but in #115
the check is compiled and never runs. The crate's `Book::assert_not_crossed`
(`src/node115-orderbook/src/matching.rs:823`) is a test helper with no executed #115 counterpart.
A modify model must not call it after re-placement, because the target continues where the
assertion would panic.

### Journal pairing and reason bytes

Within each arm, the removal and the shared insert push records of one element size, and they
grow the Vec through the same relocated slot:

| Element size | Unlink and record copy | Shared insert | CGU-A bodies | Grow slot → function |
| --- | --- | --- | --- | --- |
| `0x2b8` | `0x58dff20` (`imul …,0x2b8` / `mov edx,0x2b8`) | `0x58df360` | `0x23ce3e0`, `0x23cd2d0` | `0x64e5a28` → `0x59630a0` (`mov r9d,0x2b8`) |
| `0x2c8` | `0x58dfbc0` | `0x58df790` | `0x23d0600`, `0x23cd700` | `0x64e4f88` → `0x5962310` (`mov r9d,0x2c8`) |

Handler drops use the matching strides: `0x555dd60` and `0x555e064` use `0x2b8`, and `0x555e89c`
uses `0x2c8`. The modify operation passes reason 2. The post-match loop in `0x5901dd0` calls the
same removal `0x58e2a80` at `0x5903a91` with different reasons:

| Status byte `+0x1c` | Reason passed |
| --- | --- |
| 2 | 5 |
| 1 | none (the call is skipped) |
| any other value | 1 (`0x5903b21` → `0x5903b23` → `0x5903a70`) |

Two walks re-derive the reason in R9 from the status load `movzx eax, byte [r12+0x1c]`
(`0x5903b09`) to the call `0x5903a91`. They protect RAX and R9, and the only writes allowed are
the pinned definitions: `mov al, 5` (`0x5903a6e`) or `mov al, 1` (`0x5903b21`), then
`movzx r9d, al` (`0x5903a70`). Instructions `0x5903a74..0x5903a89` write only RDI, RSI, RDX, RCX
and R8.

### Census and walks

The census scans all of `.text` for E8/E9 instructions and validates each hit as a decoded
instruction start. The results include:

- Each unlink twin has exactly two removal callers.
- Each ring-append twin has exactly two direct callers (insert_order 1/3 or 2/4), and each
  shared-insert twin's only two direct call sites are inside its ring-append twin.
- Each crossed check's only direct callers are the two modify twins.
- Each placement entry has two callers: the modify copy, plus `0x55f7355`, `0x55f80c5`,
  `0x55f9555` or `0x55f8e35`.
- The removals have four or five callers each; for example, `0x58e2a80` adds `0x58e0694`,
  `0x58f45f8` and `0x591b14f`.

Besides the 13 failed-placement walks, 25 walks cover entry to spill, the key slots, the book,
exchange and oid registers, the user slot, and the reciprocal register. They also include both
complete cancel → consume → place → refetch → crossed-check sequences, both fetch success paths,
the key register from each perp fetch entry to its dividend move, and the two post-match reason
walks. Each walk:

- names every hop, jcc/jmp decision and call;
- protects the named registers (any of the 16 general-purpose families) and stack slots against
  caller writes, except at listed defining instructions that insns facts pin;
- allows callee-saved registers, but not caller-saved ones, across calls;
- requires re-tests of the spilled tag to agree. Arm X: `0x555dcc2`, `0x555dd3a` and `0x555e094`
  all take "not 2". Arm Y: `0x555e637`, `0x555e6a0` and `0x555e8c9` likewise.

A reaching-definition row searches backwards from a pinned use over every predecessor in the
FDE's graph. The graph has fallthrough edges, including after calls, and direct jump targets
inside the body. A body with an indirect jump is rejected. Each path stops at the first write to
any width of the register. A call defines the caller-saved registers, while callee-saved ones
cross it. A path that reaches the FDE start contributes `entry`. The resulting set must equal the
recorded definitions, and each definition must be an instruction fact. Slot rows treat writes
overlapping an RSP-relative slot the same way. They require that RSP does not move on any searched
path and that a frame-slot census of the same body shows no pointer below the slot. Each walk
definition (`allowed_writes`) must also be an instruction fact.

Two walks have frame pointers below a protected slot, and each pointer is listed with a reason as
an explicit assumption:

- the order-copy key slot `[rsp+0x538]`, which the lookup reaches through its sixth argument
  `rsp+0x510`;
- the arm Y journal.

## Implementation and comparison

Not yet implemented; this packet changes no Rust code. Compared with
`src/node115-orderbook` (`Book::modify_order` = `cancel_order` then `insert_order`):

- **Matches:** the removal precedes the re-placement, and the re-placement uses the same book key.
- **Differs, and not modeled:**
  - The binary skips the removal when the lookup tag is 2 but still places.
  - The removal's journal is consumed before placement.
  - A post-place call follows the re-placement. The crossed-book check call after it is disabled:
    mode 0, gated off in all four bodies. It must not be modelled as an assertion.
  - Modify passes reason 2, while the post-match loop passes 5 or 1.
  - A failed re-placement (result word ≠ `0x1a2`) with lookup tag ≠ 2 cancels every oid in the
    removed order's linked-oid `Vec<u64>` with reason 2. Each goes through the recursive tree
    cancel (its own linked oids first, then the oid), into the refetch journal, which is then
    consumed. The crate's `modify_order` has no such step.
  - The `#115` kind-3 removal record has no size field (`RE-006-node115-book-order-unlink`), but
    the crate's `LevelDiffEvent::OrderRemoved` carries `sz`.

These are recorded for a later Rust unit, not changed here.

## Results and limitations

`verification.json` records the result. All facts pass, and each of the 51 in-memory corruption
controls is rejected by its expected fact family. A control may patch both codegen twins at
once, so the twin comparison cannot be what rejects it. For example:

- the reason immediate 2→3 is rejected by `insns`;
- the removal call retarget is rejected by `calls`;
- the skip `je`→`jne` is rejected by `insns`;
- the grow-slot swap is rejected by `slot_calls`;
- the reciprocal constant +1 is rejected by `reciprocals`;
- a stack write over `[rsp+0x10]` is rejected by `paths`;
- moving the lookup order pointer is rejected by `paths`;
- the literal edit is rejected by `literals`;
- `mov r8, [rsp+0xed0]` turned into `mov r9, …` before the post-match removal (`0x5903a8b`
  `84→8c`) is rejected by `paths`;
- `mov rax, rsi` as the fetch dividend (`0x55e9f1c`/`0x55e9dec` `d0→f0`), `mov rax, rdx` as the
  placement dividend (`0x555debf`/`0x555fb4f` `c8→d0`) and `movabs r11` for the constant
  (`0x555dcfb`/`0x555f98b` `bc→bb`) are each rejected by `reciprocals`.

The whole-file digest and body hashes are bypassed only for these synthetic overlays.

Assumptions:

- Control enters each FDE body only at its start, so the reaching-definition graph is complete.
- Called routines return normally.
- SysV callee-saved registers are preserved.
- Callees write only through pointers passed on the walk, and not past the reviewed frame
  pointers. In particular, the lookup is assumed not to modify the new-order copy.
- The interpreter runs use synthetic inputs: a three-slot `Vec` with two live oids, and stubs for
  the tree cancel and `dealloc`. They establish the wrappers' loop, argument order and reason, not the content of real
  lookup results.
- The refetch yields the same book as the removal only if placement does not reallocate the book
  tables. That is unproved.

Unresolved:

- the meaning of lookup tags 2 and 3, the classifier tag, and result flag `+0x59`;
- what the linked-oid `Vec` at lookup result `+0x30..+0x48` holds (for example attached child
  orders), the 32-byte `Vec` at `+0x58`, and the tree cancel's lookup `0x4ef4010`;
- which journal receives the placement's insert records;
- whether the re-placed order reuses the freed slot (matching may free other slots first);
- the consumer, post-place and conversion semantics;
- the spot/perp labels beyond the cited location records;
- names for reasons 1, 2 and 5.

No gate change is requested.

## Review corrections

- **Failed re-placement branch (bytes review).** The first version walked only the `0x1a2` success
  branch and mentioned `0x58ed7a0`/`0x58ed660` only inside the twin difference list. The failure
  branch now has the following records: calls, instruction facts, `memcpy` import calls, ten
  walks, the reason-slot frame census, wrapper censuses and interpreter runs of all six wrappers.
  New controls:
  - the overlays `2→3` at `0x58ed7f7` and `0x58ed6d9`, which survived before; they are now
    rejected by `insns` and `emulation`;
  - a loop-stride change, rejected by `emulation`;
  - a fixed removal reason in the tree cancel, rejected by `insns`;
  - an unconditional skip, rejected by `insns`;
  - an RBP clobber before the consumer, rejected by `paths`;
  - a second reason-slot store, rejected by `frame_slots`.

- **Crossed-book check (bytes review).** The first version listed a crossed-book check as the last
  step of modify and as a behaviour to add to the Rust model. In #115 the check is gated by its
  second argument, and all six callers pass 0. The packet now records the gates, the whole-`.text`
  caller and template censuses, and four controls: inverting either CGU-B gate (`0x58e8984` or
  `0x58e74d4`, `84→85`), turning the CGU-A caller's `xor esi, esi` into `inc esi` (`0x2c2798a`), and
  retargeting the post-place call at `0x555e0d9` to `0x58e8970`. Each is rejected by `gates`.

- **Mechanical re-derivation of the reasons and the /10000 split.** A review showed that the first
  version proved neither claim mechanically. Overlays that clobber R9 before `0x5903a91`, or
  replace the dividend, the MUL operand or the movabs destination, were caught only by FDE body
  hashes. The claims themselves were true. The verifier now has all 16 register families, a
  pinned-definition rule for walks and the two reason walks. `check_reciprocals` now pins the
  constant register, the dividend move and its source, the MUL operand, the quotient move and a
  branch-free window. The twin fetch and twin consumer/placement quotients are added as rows. The
  four overlays from the review are now controls.

- **Single-path register proofs (bytes review, finding 1 of round 2).** The walks for the
  placement dex register and for the failed-placement consumer took only the
  `0x555dd3a` fallthrough → `0x555dd44` taken → `0x555ddaa` route. Block `0x555dd46`
  (`mov [rsp+0x380], rax; jmp 0x555ddef`) is also entered when the tag is 2 (`je` at `0x555dd3a`)
  and when `[rsp+0x4a0]` equals `0x8000000000000000` (fallthrough at `0x555dd44`). That arm still
  reaches the MUL at `0x555dec0` and the consumer at `0x555e226`. Overlays at `0x555dd46` and
  `0x555f9d6`, `mov r12, [rsp+0x380]` and `mov rbp, [rsp+0x380]`, survived every semantic family.
  The binary claims were true on every path. The verifier now has the reaching-definition family
  described above, with 18 rows over both copies, and requires each walk definition to be an
  instruction fact. Seventeen instruction facts were added; two of them pin walk definitions
  `0x555dcfa` and `0x555dd14` that were checked only by the reciprocal rows. Both overlays, each
  applied to both twins, are now controls rejected by `reaching`.

- **Reason forwarding in three tree cancels (evidence review, finding 2 of round 2).** Only
  `0x58e0280` had walks for the stored reason. In `0x58e06e0`, `0x58e0fa0` and `0x58e0b40`, only
  the FDE body hashes caught a break. Four overlays survived every semantic family:
  - x2 and y2 reloading `[rsp+0x18]` (`0x58e1318`/`0x58e133d` and `0x58e0ea3`/`0x58e0ec3`,
    `1c→18`);
  - `xor r14d, r14d` in place of a nop before y1's and x2's calls (`0x58e0a7d`, `0x58e1352`).

  The claim held in the decoded bytes. The x2 and y2 reloads are now instruction facts, and the 32
  reason rows in the table above cover all four bodies. The four overlays are controls: the reload
  edits are rejected by `insns`, and the R14 clobbers by `reaching`.

- **Capacity and length in the wrapper runs (evidence review, finding 3 of round 2).** The
  interpreter set the capacity equal to the length, so it could not show which field drives the
  loop and which sizes the free. Two overlays survived every semantic family: y1 taking its loop
  count from the capacity (`0x58ed688`, `40→30`) and x1 sizing its free by the length
  (`0x58ed7b1`, `30→40`). Only x1's count load was an instruction fact. Decoding confirmed that
  all six wrappers use `+0x30`, `+0x38` and `+0x40` as claimed. The runs now use distinct counts,
  as described above, and the 28 missing field loads are instruction facts. Both overlays are
  controls rejected by `emulation`, together with a third that sizes x1's second free from `+0x68`
  (`0x58ed82b`, `58→68`).

- **SSE stores in stack writes (lane continuation, round 3).** `writes_stack` relied on
  Capstone's access flags, and Capstone 5.0.7 marks the memory destination of `movups` as read
  only. It now also counts the memory first operand of a multi-operand instruction as written,
  unless the instruction is `cmp`, `test` or `bt`, as `RE-006-node115-modify-replace-slot-reuse`
  does. A scan of the 77 FDEs with the verifier's decoder finds 727 RSP-based stores that only
  this rule counts (725 `movups`, 2 `movq`). None overlaps the slot of a stack-slot row (4
  frame-slot censuses, 8 slot reaching rows, 13 walk slots on their hops), and every fact passes
  unchanged. A new control, `movups [rsp+0x10], xmm0` at `0x58e02dc` over x1's reason byte
  `[rsp+0x1c]` (between the store `0x58e02d2` and the reloads `0x58e05f3`/`0x58e0618`), passed
  every family before the change. It is now rejected by `reaching` and `frame_slots`.

Next question: on the arm X walk, between `0x5901dd0` entry and its ring-append call at
`0x5903fab`, which journal pointer reaches the shared insert `0x58df360`'s Vec argument? And does
any slab allocation or free occur between the modify removal and that insert?
