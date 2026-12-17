# RE-012: Which port does each consensus server listener request?

- Component ID: transport (issue #3911), with the consensus server and its two
  startup constructors as callers. Task RE-012.
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `f51713791` (origin/main) plus this change.
- Claim status: observation for the instruction facts, tables and censuses
  below. Inferences are marked. Unresolved items are listed at the end.
- Scope included: the server future's three listener slots (+0x00, +0x28,
  +0x50), both constructors that fill them, the two bind polls they call, the
  bind helper's socket arguments, and the bind result's +0x20 port word that the
  acceptor reads. Scope excluded: which constructor runs in which node mode,
  the Tokio registration internals, every error and unwind path, and any port
  the OS assigns.

## Answer

| Server future slot | Select arm label | NodePort index | Requested address |
| --- | --- | --- | --- |
| +0x00 | `consensus external tx` (`0x6061ec`) | 5 | 0.0.0.0:3998 |
| +0x28 | `consensus network` (`0x606201`) | 2 | 0.0.0.0:4003 |
| +0x50 | `consensus rpc` (`0x606212`) | 3 | 0.0.0.0:4004 |

Both constructors bind the three listeners in this order with the same indices.
The listener's DWORD +0x20, which the acceptor passes to the stream
constructor (`0x2cc0ca9`), holds the requested port. That word becomes the
connection future's +0x390 and the count key's port in the
[builder packet](../RE-012-consensus-connection-builder-115/README.md). On the
consensus network path the key is therefore (peer IPv4, 4003). On the external
tx path it is (peer IPv4, 3998). This re-derives the "listener+0x20 is the
requested port" step that the builder packet cited from
[listen-bind](../RE-012-node115-listen-bind/README.md). The constructor-to-slot
binding is new. The generic bind chain agrees with the index-6 (3999) route in
[the context-port route map](../RE-012-tcp-context-port-115/ROUTE-MAP.md).

## Reproduce

Ubuntu 24.04 x86-64, Python 3.12.3, Capstone 5.0.7 and NumPy 2.3.5. Run from the
repository root with the pinned artifact hydrated. The ELF is read as data. No
captured code is executed or emulated.

```sh
python3 research/work-items/RE-012-consensus-listener-port-115/verify.py --controls
(cd research/work-items/RE-012-consensus-listener-port-115 && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

`verify.py` checks the digest, then the 7 FDE extents and 234 instruction facts
at exact instruction starts on linear sweeps from each FDE start. It also checks
15 RIP bindings, the two u16 port tables, both state tables' entry 0, the server
future vtable and a whole-section reference census. Member and stack store
censuses, closed-range checks and an r13 check complete the set. The output must
equal [records.json](records.json). Each of 20 corruption controls must be
rejected. Each of the 15 check families must be the only rejector of at least one
control ([validation.log](validation.log)).

## Evidence

All addresses are linked ELF virtual addresses. Ends are exclusive.

**Port selection (bind polls).** Bind poll A `0x2a64130` (FDE end `0x2a64bd7`)
and bind poll B `0x2b905a0` (`0x2b91042`) dispatch on state byte +0x195
through tables `0x603058` and `0x607308`. Entry 0 goes to `0x2a64168` and
`0x2b905d8`. There, the index byte +0x194 selects a u16 from table `0x607018`
(A) or `0x60f8f2` (B). Both tables begin
`4001, 4002, 4003, 4004, 4005, 3998, 3999`. The block stores the requested
address at +0: tag word 0 (IPv4), address dword 0 (0.0.0.0) and the port at +6
(`0x2a64184..0x2a6418f`, `0x2b905f4..0x2b905ff`).

**Bound and retained port.** Poll A stores a self pointer
(`0x2a641a6`: +0x20 = base; `0x2a641d3`/`0x2a64205`/`0x2a64249`:
+0x48 and +0x68 = base+0x20). It copies the 32-byte address to +0xd0
(`0x2a64731..0x2a6474d`). From there it makes the retained copy +0xf0
(`0x2a64762..0x2a64773`) and the working copy +0x110 → +0x130
(`0x2a6477a..0x2a647b5`). The working copy goes to stack +0x20 (tag,
address +0x132 and port +0x136) and to the helper. The helper is called
through RELATIVE slot `0x64e70a8`, which resolves to `0x475b3f0` from A
(`0x2a6481a`) and from B (`0x2b90c7c`). The helper calls `socket(tag*8+2,
0x80801)` (`0x475b404`, `0x475b40c`). It builds sockaddr_in {family 2,
`rol ax, 8` of word +6, address dword +2} (`0x475b491..0x475b4b7`). It then
calls `bind` (GLOB_DAT `0x64e8a20`, `0x475b4cb`, length 16) and `listen`
(GLOB_DAT `0x64eb070`, `0x475b4dc`, backlog 0x80). On success A loads
the word at +0xf6, or at +0x10c when the tag byte +0xf0 is nonzero
(`0x2a649f1..0x2a64a0a`). It stores the word at +0xb8 (`0x2a6487f`, the
only store to +0xb8). It copies +0xb8 through stack +0xd0 to the result's
+0x20 (`0x2a64a35..0x2a64aa8`). B does the same at `0x2b90e53..0x2b90f0a`
and `0x2b90ce1`. Inference: the bound port and the retained port both come
from the +0xd0 copy of the requested address, so listener+0x20 is the
requested port. The pinned facts cover the copies themselves, not every
alias write between them.

**Constructors.** Constructor A `0x2af0660` (FDE end `0x2af45e1`) and
constructor B `0x2cbbbe0` (`0x2cbfc3f`) write the index word at +0x12bc
(= bind future +0x194, with state byte +0x195 = 0). They poll the bind future
at +0x1128 three times:

| Index | A: store / call / Ready copy | B: store / call / Ready copy |
| --- | --- | --- |
| 5 | `0x2af22d5` / `0x2af22fa` / → +0x1088 | `0x2cbd9a8` / `0x2cbd9cd` / → +0x1088 |
| 2 | `0x2af2363` / `0x2af237e` / → +0x10b0 | `0x2cbda36` / `0x2cbda51` / → +0x10b0 |
| 3 | `0x2af23e7` / `0x2af2402` / → stack +0x2510 | `0x2cbdaba` / `0x2cbdad5` / → stack +0x2170 |

A result dword 2 (Pending) returns before the copy. Only the six listed
instructions in each FDE store to +0x1088..+0x10d8. The future is assembled
on the stack: A at rsp+0x5f0, `0x2af24ef..0x2af2571`; B at rsp+0x6a0,
`0x2cbdbc7..0x2cbdc49`. Future +0x00 comes from +0x1088, +0x28 from
+0x10b0 (its +0x20 at future +0x48 from +0x10d0) and +0x50 from the third
result. The store censuses of both assembly ranges are complete for the
first 0x78 bytes and for the third result's spill. No direct branch from
outside enters either range. A allocates 0x9a0 bytes (`0x2af2652`) and copies
the future with `memcpy` (`0x2af2679`). It spawns the allocation with vtable
`0x6447210` through `0x15d6730` (`0x2af268d`, `0x2af26a2`). r13 holds the
allocation and is not written on either path to `0x2af269f`, including the
once-init detour `0x2af376e..0x2af37aa`. B passes its stack future to
`0x2a90fe0` (`0x2cbdd32`, the only reference). That helper does the same
allocation, copy and spawn.

**Server.** Vtable `0x6447210` is {drop `0x2a998b0`, size 0x9a0, align 8,
poll `0x2afa140`}. Slot `0x6447228` is the only RELATIVE relocation naming
the poll. No direct or RIP reference names it. The only references to the
vtable are the two spawns and their unwind drops (`0x2a91090`, `0x2af39a1`).
The poll's base is rdi (`0x2afa154`). It has no store through rbx to
+0x00..+0x78. Its select states hold rbx+0x00 (`0x2afab49`), rbx+0x28
(`0x2afab70`) and rbx+0x50 (`0x2afab97`), next to the three labels above.

## Implementation and comparison

No Rust code changes in this packet. The port values are fixtures for the
accept-side admission model in `net-utils`. No compiled-code comparison or
byte-identity claim is made.

## Results and limitations

| Metric | Value |
| --- | --- |
| FDE extents / instruction facts / RIP bindings | 7 / 234 / 15 |
| Port tables / state tables | 2 × 7 values / 2 entries |
| Member / stack store censuses | 5 / 4 (complete within window) |
| Corruption controls rejected | 20 / 20 |
| Check families with a sole control | 15 / 15 |

Unresolved:

- Which node modes run constructor A and which run constructor B. Both give
  the same ports. The
  [non-validator route packet](../RE-012-node115-nonvalidator-mode2-startup-route/README.md)
  routes `run-non-validator` through `0x2af0660`. This packet does not check
  that route.
- Whether a runtime option can change the NodePort index or table. Both tables
  are read-only data, and the index words are immediates.
- The acceptor's state jump tables, and register-indirect calls beyond the
  reference census.
- The port the OS reports for the socket. This packet shows only the
  requested port.

No progress gate is requested, and the transport gates stay false. Next
question: does the external tx builder `0x29f7780` admit with the same count
cap, given that its key port is 3998?
