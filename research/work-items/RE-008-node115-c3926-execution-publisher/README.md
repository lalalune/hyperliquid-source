# RE-008 · #3926 · Consensus execution state publisher (0x2af7150)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the step that reads the execution state and sends it on?
- Claim status: observation for bytes, destinations and data; inference for names and source shape. No gate is
  requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x2af7150, publish the execution state | 1,694 | 1,547 | 37 |

The [projection packet](../RE-008-node115-execution-projection/README.md) and the
[producer packet](../RE-008-node115-execution-history-producer/README.md) described this function and its input without
source. The match adds:

- If the object holds a 20-byte address, a ticker decides whether to run `firewall_ips_maybe_update` (128:34). The
  step then computes a set of addresses, compares it under a measured lock (`check_computed_ips`, 138:29) and replaces
  the old one if they differ (`update_computed_ips`, 139:30). Lines are in `node/src/consensus/execution_state.rs`.
- The computed value is 104 bytes: a fallible list of 24-byte rows, a word, two B-tree sets and three words. Its
  drop glue at 0x2ab8410 shows the list and the sets.
- Both row selections compile from `iter().max()`. The 32-byte rows are `(u64, BTreeSet<_>)`, and 0x23316c0 has the call
  shape of the set's `cmp`. An equal later row wins.
- The step sends the projection (153:30), then the whole 176-byte update (154:21).
- It records its own run time in seconds with a count of one (155:30), or zero if the time is not finite.

## What decided it

| Change to the model | Effect |
|---|---|
| address passed by reference, not by value, to the call that reads the state | same size, but its stack slot is shared with the lock labels |
| state reference without interior mutability | 1,710 bytes: the state pointer is loaded before the ticker branch |
| metric count of four bytes | same size, last two argument moves swapped |
| `!= INFINITY` instead of `is_finite()` | 1,693 bytes |
| 4 or 8 codegen units instead of 16 or 32 | 1,678 bytes |

The first four rows are controls in the verifier. The last is a trial from the search.

## Limits

- Every callee is a stand-in. Only arguments, layouts and destinations are compared.
- Interior mutability is one way to get the late load of the state pointer. The bytes do not show what the wrapper holds,
  and the model's counter is a placeholder.
- The element types of the sets and the ordering of the 64-byte rows are open. The model's `Rows` only has the right size.
- `others` in the model gives the stand-ins a second caller. Why they were not inlined in #115 is not explained.
- Unwind tables are not compared or registered.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-execution-publisher
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 1,694 one-bit corruptions, four constants, three
texts and five source edits that must not match. [Source](source/server.rs), [comparison](records.json),
[unlinked body](rebuilt.hex).
