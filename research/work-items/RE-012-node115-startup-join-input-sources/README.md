# RE-012: where node #115's gossip-startup future gets the fields it carries into the join window

- Component ID: `node-runtime` (issue #3927, task RE-012). This continues the next question of
  [the startup join selection exits](../RE-012-node115-startup-join-selection-exits/README.md): the
  join helper `0x56467d0` binds the gossip startup future's fields `+0x460` (height), `+0x959`
  (expected byte), `+0x508` (digest), `+0x468`/`+0x548` and the join handle `+0x578`. This packet
  traces, inside the future poll `0x2ad7140`, which of those come from the peer response and which
  from local configuration, and identifies the thread behind the join handle.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: repository `afd8237a3`. New code is MIT; no external or unlicensed source was used.
- Claim status: `verify.py` re-derives every observation from the pinned ELF: instruction bytes,
  FDE extents (`tools/fde_extents.py`), `.rela.dyn`/`.rela.plt` relocations, the 12 jump tables, the
  control-flow graph, the async state machine, abstract (register, stack-slot, future-field) values,
  reaching definitions with path-fact edge pruning, callee summaries, and a constraint-aware
  cross-poll walk. Every store writer in a record carries its decoded source operand
  (`store 0x2ad86b2 [0x460/8] <- r14`), and every register hop and value check is bound to the
  decoded use instruction: at a plain store the traced register must be the stored operand, at a
  call an argument register, elsewhere a register the instruction reads (recorded as `use_insn` and
  `role`). Field *names* (`chain`, `try_new_peers`, ...) are observations only in that they
  are the label strings the `GossipConfigInner` `Debug` formatter emits for each offset. The
  `std::thread::spawn` identity and the `rmp_serde` decode-error layout are inferences, marked below.
- Scope included: the gossip startup future poll FDE `0x2ad7140..0x2adce3a` on normal flow; the
  join-window reads at `0x2ad9eae..0x2ad9ec8`; the response poll `0x2b67e50` call at `0x2ad7ff7`; the
  constructor `0x2af45f0` that first polls the future; the `GossipConfigInner` `Debug` formatter
  `0x5656a20`; the thread spawn helper `0x2d46f90`, its boxed main `0x2dd68b0`, the closure body
  `0x4d99190`, and the vtable `0x64512a0`.
- Scope excluded: the join helper body itself (prior packet); the peer response producer `0x2b67e50`;
  the semantics of the decoded message; and the exact nested sub-state pairing of the resume arms
  (see limitations).

## Result

The future `0x2ad7140` keeps `rbx = rsi = F` (the future) at all 25 checked sites. Its main state
byte is `F+0x58`, written only at `0x2adbdf3` (suspend), with resume values 1/3/4/5 and a 6-arm
dispatch table `0x603ef0`. Ten further byte-indexed dispatch tables select nested sub-states
(`F+0x7d`, `F+0x963`, `F+0x958`, `F+0x950`, `F+0x948`, `F+0x940`, `F+0x939`, and three on
`F+0xe00`/`F+0xff8`/`F+0xff2`).

| Future field (read at the join window) | Source | Chain |
| --- | --- | --- |
| `+0x460` height | **peer response** | `0x2ad86b2` stores `r14`; `r14` = `[rsp+0x20]` (fresh) or `+0x3a0` (resume); `[rsp+0x20]` = `F+0x260`; `F+0x260` lies in the `0xa0`-byte copy `0x2ad84cb` of `F+0x120`, which is part of the `F+0x88` image `memcpy 0x2ad8456` of the `0x2b67e50` result buffer `rsp+0xd78` |
| `+0x448`/`+0x458` vector | **peer response** | `0x2ad869d`/`0x2ad86ab` from `F+0x300`/`F+0x310`, the result vector |
| `+0x468..+0x4e8` hash record | **peer response** | eight `movups`/`movdqu` pairs copy `F+0x318..+0x398` to `F+0x468..+0x4e8`; `F+0x318..+0x398` is the `0x2ad861d` copy of the frame image `rsp+0x400..+0x480`, whose eight 16-byte stores `0x2ad856a..0x2ad85c2` each write the register loaded from `F+0x138..+0x1b8` (`0x2ad854c..0x2ad85b1`), the `0x2ad8456` response image |
| `+0x508`/`+0x518` digest | **peer response** | `0x2ad8d3a`/`0x2ad8d41` from `[rbp+rax]`, `rbp = F+0x88` (result image), `rax` = `0x438` or `0x440`, i.e. hash record `+0x58`/`+0x60` |
| `+0x959` expected byte | **local configuration** | `0x2ad8679` stores `cl`; `cl` = `[rsp+0x30]` (fresh) or `+0x3aa` (resume); `[rsp+0x30]` = `F+0x7a` = `F+0x57` = byte `+0x42` of `*[F+0x38]`; `F+0x38` is set by the constructor to point at the cloned `GossipConfigInner`, whose `+0x42` the `Debug` formatter names `chain` |
| `+0x578..+0x590` join handle | **spawned std thread** | `0x2ad8f4e/55/5c` from the output of `0x2d46f90` (`std::thread::spawn`), whose closure takes the peer vector `F+0x448` and decodes it |

So the three fields divide cleanly: **`+0x460`, `+0x448`, `+0x468` and `+0x508` all come from the
`0x2b67e50` response poll result; `+0x959` is the local `GossipConfigInner.chain` byte.** The join
handle is a `std::thread` that decodes the peer vector.

### `+0x959` is the local `GossipConfigInner.chain` byte

The `Debug` formatter `0x5656a20` names `GossipConfigInner` and binds, by the pointer each
`core::fmt` field call receives: `n_gossip_peers +0x0`, `root_node_ips +0x10`, `reserved_peer_ips
+0x28`, `try_new_peers +0x40`, `split_client_blocks +0x41`, `chain +0x42`. The constructor
`0x2af45f0` (which first polls the future at `0x2af4d07` with `rsi = outer+0xf8 = F`) clones this
record: `outer+0x40` holds the `Arc`; the tag byte `Arc+0x10` selects the fixed record at `Arc+0x18`
or, under a `parking_lot` read lock (cmpxchg `+0x10`, release mask `0x12`), the record at `Arc+0x20`.
It copies the record's `+0x42` to `outer+0xd2` and sets `F+0x38` to point at the copy. The poll reads
byte `+0x42` of `*[F+0x38]` into `F+0x57`, carries it to `F+0x7a`, `[rsp+0x30]`, and stores it to
`F+0x959` at `0x2ad8679`. The same `[rsp+0x30]` byte feeds the greeting/quorum checks
`0x1506e40`/`0x1507680`/`0x56471b0`.

### The join handle is a std thread decoding the peer vector (inference on the library identities)

`0x2ad8f28` calls `0x2d46f90` with `rdi = rsp+0x350` (output), `rsi = rsp+0x100` (builder), a zero
stack size, and a seventh argument `rsp+0x220` holding the peer vector `F+0x448`. `0x2d46f90` carries
the `"RUST_MIN_STACK"` lookup of `std::thread::spawn`, boxes a `0x40`-byte closure (vector at `+0x28`)
with vtable `0x64512a0` (`size 0x40`, `align 8`, `call_once = 0x2dd68b0`), wraps it in a `0x18`-byte
`dyn` box, and hands it to the native spawn `0x5c87b50`. The boxed main `0x2dd68b0` runs the closure
body `0x4d99190`, which builds a byte reader over the vector and calls `0x4bacee0`; on tag `9` it
yields `0x44` and the value (an `rmp_serde`-style decode, inferred from the 9-variant error enum with
`String` at tags 5/6 and `io::Error` at tags 0/1). The three output words become `+0x578..+0x590`.

## Reproduce

```
python3 research/work-items/RE-012-node115-startup-join-input-sources/verify.py        # checks records.json
python3 research/work-items/RE-012-node115-startup-join-input-sources/verify.py --write # regenerates it
sha256sum -c research/work-items/RE-012-node115-startup-join-input-sources/MANIFEST.sha256
```

`verify.py` authenticates the target digest, re-derives every record, and then runs 26 corruption
controls: each patches one load-bearing byte and must be rejected for the stated reason (e.g. moving
the `+0x959` store to `+0x95a`, reading the clone byte at `+0x41`, breaking the `GossipConfigInner`
`Debug` label, changing the suspend state values, or altering the spawn's seventh argument). Eight of
them change only the register a traced store writes (`+0x460` r14->r13, `+0x959` cl->dl, `+0x508`
xmm0->xmm2, `+0x448`/`+0x468` xmm0->xmm1, `+0x578` rcx->rdx, `+0x57` cl->dl, clone `+0x42`
r14b->r15b); before the source-operand binding the verifier accepted such patches with unchanged
records. Four more patch the record image behind `+0x468`/`+0x508`: two change the register a frame
store writes (`0x2ad856c`, `0x2ad85c4`) and two the address a load reads (`0x2ad8557` `+0x148`->`+0x548`,
`0x2ad85a6` `+0x198`->`+0x598`, a range inside both digest windows). The run prints
`26/26 corruption controls rejected`.

## Evidence

- `verify.py` — self-contained; needs only `capstone` and `tools/fde_extents.py`.
- `records.json` — generated; the derived observations, state machine, hops and control outcomes.
- `MANIFEST.sha256` — sha256 of `README.md`, `verify.py`, `records.json`.

## Implementation and comparison

The analyzer is a forward abstract interpreter over `(register, stack-slot, future-field)` values in
the pointer spaces `SP` (frame), `F` (polled future) and `O` (outer/constructor future), propagated
only from the entry so landing pads never merge `TOP` into `rbx`. On top of it: backward reaching
definitions; path facts (`cmp reg32, imm; je/jne` edge pruning, used for the `r14 != 2`
response-tag path) with a backward-reachability test so a definition on a pruned branch is dropped;
verified callee summaries (the `0x5c84210` timespec helper writes only through `rdi`; the leaf writes
only through `rdi`); and a **cross-poll walk** that steps through the suspend/resume edges. The
cross-poll walk carries nested-dispatch constraints: walking back into table target index `k` on byte
`F+s` adds `F+s in {k}`; a constant store that disagrees prunes the path, a copy carries the
constraint to its source byte or register, and reaching construction satisfies a constraint only when
index `0` is still allowed (state bytes are zero at construction). With it, the join-window reads of
`+0x959`, `+0x460`, `+0x508`, `+0x468` and the handle each resolve to a single in-poll writer.

Assumptions, stated explicitly: **A1** calls return normally unless they are `_Unwind_Resume`
(`0x63f0a50`); **A2** a call receiving a pointer into `F` at or below a traced field does not write it
(recorded per hop); **A3** a path reaching construction with a nested-dispatch constraint still
pending is an execution only when that selector allows index 0. Stores through unresolved bases are
assumed not to alias the frame or `F`. Landing pads and padding are excluded.

Cross-lane: `+0x959` (local chain byte) is the value compared, in the join helper, against the
peer-derived built byte `[box+0xb9a]` that a6 (constants) traces — consistent with the chain being
local configuration and the built byte being the response's. The `GossipConfigInner` offset map here
(`try_new_peers +0x40`, `split_client_blocks +0x41`, `chain +0x42`, `reserved_peer_ips +0x28`) is the
formatter's own labels; where other node-runtime packets call future-layer `+0x40` a "policy" field,
that is the *outer future's* `+0x40` (the `Arc`), a different object from `GossipConfigInner+0x40`.

## Results and limitations

- The four response-sourced fields and the local chain byte are established by single in-poll
  reaching-definition chains plus the cross-poll join-window reads; all 26 controls reject.
- Correction (review of `2651988aa`): the first version formatted store writers from address, offset
  and size only and typed the traced register by hand, so a patch that changed only the stored
  register (e.g. `0x2ad86b4 b3->ab`, `mov [rbx+0x460], r13`) still passed with byte-identical
  records. The conclusions were right on the #115 bytes but that junction was not re-derived; it is
  now (writer strings pin the source operand, hops bind the register role, and the clone's
  `+0x00..+0x10`/`+0x40`/`+0x41` stores gained the register hops they lacked).
- Correction (same review, `+0x468`/`+0x508` provenance): the eight record-image stores at
  `rsp+0x400..+0x480` were identified by store address only, and one cross-poll check at `0x2ad854c`
  covered `F+0x138/0x80` without tying any of the loads `0x2ad854c..0x2ad85b1` to the address it
  reads or to the store that writes its register. Each pair is now bound (store source, register
  hop to the pinned load, exact load address, and the response image as the writer at each load),
  and so are the hash-record and vector copy loads `0x2ad8696..0x2ad871b`.
- Inferences (not byte-forced): the `std::thread::spawn` / `Box<dyn FnOnce>` identity (from the
  `RUST_MIN_STACK` string and the four-word vtable shape) and the `rmp_serde` decode-error layout.
- Limitation: the chain byte is also reloaded on the nested resume arms (`F+0x963==0 -> +0x962`,
  `F+0x958==0 -> +0x3aa`); the in-poll *save* instructions are shown (`0x2ad847e`, `0x2ad864d`,
  `0x2ad862f`), but pinning each reload to its save across the layered `F+0x7d/F+0x963/F+0x958`
  sub-state machine needs full sub-state pairing, which this packet does not do. The join-window
  reads do not depend on that pairing.
- Open: the container at `GossipConfigInner+0x28` is labelled `reserved_peer_ips`; the constructor
  clones it with a BTree-shaped helper guarded by a length and an unwrap, so whether it is a
  `Vec<Ipv4Addr>` (as the current `src/node-runtime/src/gossip_config.rs` model has it) or a
  `BTreeSet` is unresolved.

Next question: does the join helper compare `F+0x959` (this local `chain`) against `[box+0xb9a]`
directly, or against a byte re-derived from the decoded peer vector, and at which of its exits?
