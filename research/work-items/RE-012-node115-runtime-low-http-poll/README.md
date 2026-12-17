# RE-012: HTTP server poll completion and unwind

Component: node-runtime, issue #3927; integration dependency #11358.
Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision: `ea35af179f`. All addresses are ELF virtual addresses.
Owned FDE: `0x2ae1360..0x2ae1681` (801 bytes), below `0x4fac710`.

## Bounded question and observations

Does the small node.rs async poll return a server error, and which state does
it retain when the child is pending, completes, or unwinds? This was an
unchecked function in #3927. The verifier authenticates the ELF and exact
FDE, reads the four signed jump-table entries at `0x60408c`, and verifies
the instruction fields and destinations in the decisive blocks.

| State at future +0x278 | Destination | Observed route |
| --- | --- | --- |
| 0 | 0x2ae1388 | Initialization; set capture-live byte +0x279 to 1 |
| 1 | 0x2ae15ed | Call through 0x64e1368 to 0x1681e60 |
| 2 | 0x2ae15e0 | Call through 0x64e1360 to 0x1681e80 |
| 3 | 0x2ae1566 | Poll child at future +0xc0 using 0x2a1d950 |

States 1 and 2 supply the same Location, node/src/node.rs:236:65. Their
interpretation as completed and unwound states follows the explicit stores
below, independently of names for the two panic helpers. No bounds check
precedes the jump table; states outside 0..3 have no recovered valid meaning.
The scalar model's Invalid variant is a modelling boundary, not a native exit.

After the child call, RAX == 1 selects state 3 and returns the low bit (1).
The child is not dropped and RDX is not inspected on this path. Otherwise,
the code saves RDX, calls the child drop at 0x2aa9cd0, then tests that saved
word. Zero stores state 1 and returns RAX & 1. Nonzero reaches the literal
`called Result::unwrap() on an Err value` (with backticks in the binary),
length 43, and Location node/src/node.rs:239:112 through 0x1680c30.
It does not return the error. The model tests only the inferred valid Ready
tag 0 and Pending tag 1; other child return tags remain outside its contract.

Unwind during the child poll drops the same child at 0x2ae1639. The shared
landing path tests capture-live at +0x279, conditionally calls 0x2ab04c0,
stores state 2 and calls _Unwind_Resume at 0x63f0a50. The flag is cleared at
0x2ae14e7 before moving the captured value into the serving setup. Cleanup
that itself panics need not reach the state-2 store.

## Callee attribution and inference

The direct calls agree with existing independently compiled dependency
comparisons: 0x2e6b8b0 is hyper 0.14.32 AddrIncoming::from_std,
0x29f8780 is hyper Server Builder::serve, and 0x2aa9cd0 is the server drop
with axum routing IntoMakeService. See
[external slots](../RE-002-node115-thinlto-external-slots-link/linked-comparison.json).
0x2ab04c0 is RouterInner drop in
[teardown link](../RE-002-node115-hashbrown-wave20-teardown-link/linked-comparison.json).
These names are attribution from earlier packets; this packet checks the
call destinations, not those helpers' entire implementations. The identity
of 0x2d4c6d0 and all initialization field types remain unresolved here.

For #11358 this establishes an integration constraint: treating a failed
server future as a successful lifecycle completion would disagree with this
native path. It does not establish which command starts this server, its
bind address, routes, or relationship to peer listeners. No application or
container behavior was changed on the strength of those unknowns.

## Reproduction and evidence

Change types: non-ui

Proof of change: Previously unchecked 801-byte poll now has an authenticated
four-state dispatch, two Location records, and explicit error/drop ordering.
`disassembly.txt` retains GNU objdump 2.42 output. `records.json` retains the
body hash, instruction anchors, direct and indirect destinations, scalar
build command and corruption-control count. No normalization mask is used.

Test results: `verify.py` builds committed `state.rs` twice using rustc 1.95.0,
edition 2021, opt-level 3, ThinLTO, checked overflow and --emit-relocs, requires
identical complete test ELFs, and runs four scalar tests. This std-only model
has no allocator dependency, Cargo graph or source-byte equivalence claim.
Each checked code/table/literal byte is mutated separately and must fail;
tests additionally redirect a call to a different valid drop destination.
The Python tests parse the authenticated target; they never execute it.

Runtime logs: [offline.log](offline.log). Exact commands, from repository root:

```sh
python3 research/work-items/RE-012-node115-runtime-low-http-poll/verify.py
python3 -m unittest -v tests.test_node115_runtime_low_http_poll
(cd research/work-items/RE-012-node115-runtime-low-http-poll && sha256sum -c MANIFEST.sha256)
```

This is a partial semantic reconstruction. Zero byte windows registered;
no full-body compiled comparison or gate advancement. Original state layout,
initialization, helper closure, LSDA and unwind identity, and caller reachability
are unfinished. Next reconstruct the concrete axum server future and the
160-byte captured value transfer through 0x2d4c6d0 before attempting the full
801-byte comparison. Existing target-derived or placed bytes supply no credit.
