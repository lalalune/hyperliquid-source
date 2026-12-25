# RE-015 #3921: four info-api functions, node #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither the captured node nor any built program was run.

| Address | Bytes | Equal in the object | Fields | Subject |
|---|---:|---:|---:|---|
| 0x2b807f0 | 1671 | 1599 | 18 | agent, vault and abstraction facts of one user |
| 0x2b91f90 | 1522 | 1427 | 24 | clearinghouse state of one user on one venue |
| 0x2f063f0 | 1842 | 1655 | 47 | liquidation price of one position |
| 0x420db30 | 856 | 833 | 6 | address of the deployer of a named venue |

For each one the length, every byte outside the relocation fields, the unwind program and the exception table equal the node, and every field
resolves to the one address bound to its symbol in `cases.json`. Bytes inside the fields come from the node addresses, not from a link of this harness.
A fifth function of the task, 0x2f17800 (2263 bytes), has no source here and stays open.

## Observations

- 0x2b807f0: a zero address, or the 20 bytes at 0x7c93a9, is replaced by the lazy value at 0x64fda20 (once word 0x64fda38). Lookups by that key: +0x4660
  (0x4716d90), a tree or ring at +0x1588 (0x24cd450), +0x14d8 (0x2b6e390) and twice the row reader 0x2a8a600. The 64-bit word at +0x10 of the +0x14d8 row is divided by 100.
- 0x2b91f90: without a given account it reads the map at venue+0x60 (0x4716be0) and falls back to the lazy value at 0x64fda80. It calls 0x3beb980 three times
  (flag 1 kind 1, flag 0 kind 1, flag 0 kind 2), then 0x446bdd0, then the collector 0x2370ff0. Eight results plus two more are divided by 1e6. The time is a chrono value turned into milliseconds, not below 0.
- 0x2f063f0: 0x3c43150 resolves the word at position+0x38 to a tier table, 0x2ee49a0 collects 32-byte rows from two iterators, 0x38b54b0 takes the absolute value of
  the sixth argument, 0x3beb700 the account. Sums and the difference call 0x4524e40 on overflow, all with the one location `l1/src/qtys/impl_ntl.rs:70:1`.
  Failed conversions name `l1/src/qtys/mod.rs:847:1`; a missing asset row names `l1/src/perp_meta.rs:163:38`. The first row whose price is above 0, at most 1e15 and inside the row bounds is returned.
- 0x420db30: compares names in the map at +0x140 (ring or tree, 0x37c4200), refuses status byte 0 and a missing name with "invalid venue", tag 0x191.
  Its two direct calls are in 0x2a3f6f0, which no registry window covers. The sibling 0x420e150 is registered under action-dispatch.

## Source shape that decides the bytes

- 0x2b807f0: the body is private to its codegen unit behind a public wrapper, so the reply pointer is not returned in rax. Atomic words in the state head keep loads from being moved up.
- 0x2b91f90: the row iterator comes from a function without an inline hint, which gives it a stack slot of its own. The two divisions by 1e6 sit in the other crate. Field order in the `Margin` literal is used, value, notional, balance.
- 0x2f063f0: the sum and the difference are functions without an inline hint. The asset row reader and the size scale sit in the other crate; with both in this crate two landing pads merge (1840 bytes).
- 0x420db30: the lookup is a const-generic function inlined twice, so that the two users do not share its search. The test is `status != Pending`; `status == Active` differs in 2 bytes.
- `#[unsafe(no_mangle)]` on four small functions of `l1` only keeps their MIR out of the calling crate. It says nothing about names in the node.

## Inferences

- All names of types, fields and functions are descriptive. "Agent", "quiet", "vault", "portfolio", "liquidation price" and the like follow labels of earlier packets and the arithmetic.
- 0x420db30 is reported under info-api because of its callers. Its data type belongs with the outcome tracker of action-dispatch, so the module is open.

## Unknowns

- `records.json` lists under `referents` how far each callee is shown. Equal bodies: 0x5c87d50, 0x1680c10, 0x1680c30, 0x1680cab, 0x2ca4280. All other functions of the
  harness are stand-ins or other instances, and their addresses rest on the place of the call: 0x24cd450, 0x4716d90, 0x2b6e390, 0x4716be0, 0x2a8a600, 0x3beb980, 0x446bdd0, 0x2370ff0, 0x2ee49a0,
  0x3c43150, 0x38b54b0, 0x3beb700, 0x4524e40, 0x37c4200, 0x42320d0. 0x24465c0 has the length of the built tree walk, but 766 fixed bytes differ, so the key and value types of the cache map are not settled.
- Struct words that these bodies do not read are padding of the harness. The first-party panic locations above are recorded beside the harness locations, which differ.
- No claim about a linked image or about a whole component.

## Reused material

`verify.py` is the comparer of RE-015-i3921-profiled-reads-r2b-115. `harness/venue` starts from the sources of RE-010-i3924-action-dispatch-wave2, the iterator shape of the scan from
RE-012-info-position-bounds-115. chrono, indexmap and jemalloc are the vendored copies under `src/`.

## Replay

    python3 research/work-items/RE-015-i3921-functions-r3b-115/verify.py
    HLM_TARGET=<scratch> python3 research/work-items/RE-015-i3921-functions-r3b-115/verify.py --rebuild --controls

`offline.log` is the real output. The controls corrupt an opcode, a field, a binding, the exception table, the unwind program, a constant, a location and the length; each must be rejected.
