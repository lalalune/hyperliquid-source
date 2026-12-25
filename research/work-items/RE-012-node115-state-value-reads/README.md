# RE-012 #3921: Five profiled read closures of the chain state and the link table

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f0f08db722`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.

**Result.** 5 complete functions of the node (9,096 bytes, 8,051 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive.

| Node function | Bytes | Component | Compiled function |
| --- | ---: | --- | --- |
| `0x2a4dc20` | 1,902 | evm-rpc | `profiled read closure: simulation query by value (0x2a098b0)` |
| `0x2a52620` | 1,820 | info-api | `profiled read closure: settled outcome reply by outcome id (0x297bcb0)` |
| `0x2a56420` | 1,822 | info-api | `profiled read closure: boxed 0x248-byte info of an optional user (0x2b7d0a0)` |
| `0x2a56b40` | 1,793 | info-api | `profiled read closure: gas auction status of one deployment kind (0x2f055b0)` |
| `0x4fc92c0` | 1,759 | consensus | `profiled read closure: encode a frame and pass it to the links of an address (0x57e77f0)` |

Each function is the closure that `ProfiledRwLock::compute_read` runs inside its outer lock scope. RDI is the reply when it is returned
in memory, and the closure environment follows. The three info closures and the eth_call closure (0x2a4dc20) read the 0x470-byte state (enabling byte at lock+0xb20, boxed
chain at +0xb00), `0x4fc92c0` a 0x38-byte state (enabling byte at lock+0x6e8). The common sequence is described in
RE-012-node115-dex-named-reads: copy the call site, time the acquisition, optionally track the overlap with a waiting writer, read,
release, time the hold, sample one in 50, record, and force a lazy report after more than three seconds.

Observed in the node code

| Function | Captures | Reader | Reply |
|---|---|---|---|
| 0x2a56b40 | &lock, &site, byte 0..=2 | 0 selects the auction at chain+0x45b0, 2 the one at +0x45f0, 1 gives no reply; an auction whose first word is 2 gives none either; then 0x2f055b0(auction, chain+0x90, copy of the 12 bytes at chain+0x60) | niche in the first word |
| 0x2a4dc20 | query of 0x220 bytes, &lock, &site | 0x2a098b0(query, chain) takes the query; it is released by 0x29eba30 when the clock call before the reader unwinds | 0xa0 bytes, 16-byte aligned; cleanup 0x29e7280, with the overlap 0x29e9de0, with both times 0x29ec000 |
| 0x2a52620 | &lock, &site, u64 outcome id, bool | 0x297bcb0(id, bool, chain) | 0xd8 bytes; the word at +0xc0 below 2 means that 0x29f2e20 releases the strings |
| 0x2a56420 | &lock, &site, optional 20-byte user | an absent user becomes 20 zero bytes; 0x2b7d0a0(chain, user, a one-byte stack place without content) | 0x248 bytes moved to the heap; cleanup 0x29ee570, boxed 0x29f2690, boxed with the measurement 0x29e5210 |
| 0x4fc92c0 | &lock, address, &kind, &message, &site | copies the address, encodes (kind, 0, message bytes) through 0x58610b0, moves the bytes into a counted 0x28-byte allocation, calls 0x57e77f0(state, address, allocation) | none |

What the source shape had to say for equal bytes

- The reader gets the guard, not the state: in 0x4fc92c0 the address of the state is formed after the allocation.
- In 0x2a4dc20 and 0x2a56b40 the measurement returns before the record and the report (`read_parts`). Then the captured query is dead by the
  report and its stack slot is reused there. In 0x2a52620 and 0x2a56420 one helper does all three (`read_whole`), which decides the order in
  which the captured user and the call site are copied. 0x4fc92c0 is equal with both. One source form that gives all five has not been found.
- wait, held and value are fields of a struct, so a 16-byte aligned reply precedes both times.
- The tag of the 0x2a52620 reply lies behind strings whose capacities would offer a larger niche. The harness hides those with a cell. How the
  node type avoids them is unknown.

Inferred: all names, among them "simulation", "auction" and "links", which follow the labels of the callees in the registry. The reader bodies are placeholders.

Build devices: `#[inline(never)]` on the outer scope and on the reader stubs; the crate `sampler` for everything outside the reading crate; the lazy
report value in another module; `hold`, a second owner of the released types; `owned_query` in the module of the closures. The five bodies
are equal at 2, 4, 8 and 16 codegen units.

Open: the readers 0x2a098b0, 0x297bcb0, 0x2b7d0a0, 0x2f055b0 and 0x57e77f0, and the callers of the scope.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 29 referenced symbols: 13 different body; 9 equal body; 3 static or table; 2 not compiled by this harness; 1 same length; 1 import. The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.
- No match of a caller, a callee or a module follows from these windows.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-state-value-reads/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-state-value-reads/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
