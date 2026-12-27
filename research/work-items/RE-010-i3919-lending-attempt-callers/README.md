# RE-010 #3919 · Callers of the lending attempts, with and without caps

Component `exchange`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x2761cd0` and `0x2761fe0`? Neither had a comparison window.

| FDE | Bytes | Raw-equal | Relocation bytes | Differing outside |
|---|---:|---:|---:|---:|
| `0x2761cd0..0x2761fd6` | 774 | 732 | 44 in 11 fields | 0 of 730 |
| `0x2761fe0..0x27622e6` | 774 | 732 | 44 in 11 fields | 0 of 730 |

## Findings

Both run one lending change for one account:

1. `0x2761cd0` calls the access check `0x451d1c0` (operation, token, the flag that skips the user
   cap). `0x2761fe0` checks a switch in the state itself: byte `+0x14c` must be set for every
   operation, and byte `+0x14d` must be clear for operations 0 and 3. Failure is error 10.
2. The user's lending state comes from the request, else from the lookup by address `0x369a210`.
3. The attempts run: `0x2bb68e0` with caps ([packet](../RE-001-node115-bole-three-attempts-with-caps/)),
   `0x2bb48c0` with two request flags in place of the cap flag.
4. A result that raised the balance must pass `0x3bf4fa0` (account, address, token, amount).
   Failure is error 12, and the result is dropped.

## What decides the bytes

- The user is looked up inside the argument list of the call. A `let` before it moves the address
  copy to another stack slot.
- The reference to the metadata is taken in the block that builds the closure, after the lookup.
- The closure is written in the call. Its captures are, in order, time, address, token, operation,
  flags, reserves, amount, metadata.
- The switch check is a method on a reference to the two flags. Taking them by value changes the tests
  in the jump table arms. Whether it returns a `Result` or a bool makes no difference.
- The generic function for the attempts is private to the crate. If a generic public function can
  reach it, it is exported and called through the GOT.

Names and types are inferred.

## Method and limits

`python3 -B check.py --rebuild` builds the workspace in [harness](harness/) (rustc 1.95.0,
opt-level 3, overflow checks, thin LTO, 256 codegen units, no external packages) and compares both
functions. The workspace is that of the packet above, with the feature `apart` and
`-import-instr-limit=50` for the same reasons. The option decides the callee `0x2bb68e0` (3,023 bytes
without it); the two functions of this packet have the same bytes without it.
`placed.bin` holds the object bodies with each
relocation field filled with its destination read from #115; every destination is checked first and
listed in `records.json`. Output: [offline.log](offline.log).

Operands (22):

- Equal bodies: `0x2bb68e0` (2,435 bytes), the drop `0x2780be0` and `panic_in_cleanup`. The jump
  table `0x5f5768` has equal offsets.
- Named stand-ins with the observed signature only: `0x451d1c0`, `0x369a210`, `0x3bf4fa0`.
- Different bodies: `0x2bb48c0` (2,515 bytes in the node; the harness has only its three-attempt
  loop) and the B-tree step `0x2444fa0` (938 bytes, 675 in the harness, which inlines less).
- Imports and the allocator are identified by symbol.

The unwind record (range, frame program, personality, call-site and action tables) of every
function is equal too, measured with `tools/unwind_compare_115.py`.

Not shown: the source of `0x2bb48c0`, and the whole executable.
No node was run and no network was used.
