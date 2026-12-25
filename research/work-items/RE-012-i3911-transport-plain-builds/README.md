# RE-012 #3911 · Three transport bodies from plain rustc: 0x4785a10, 0x47855c0, 0x5a5ba50

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
Static comparison only: the node was never run, and the objects compiled here are neither linked nor run.

The registered bodies of these functions came from builds with LLVM options that no known crate uses. This packet gives the
same bodies from one ordinary build: rustc 1.95.0, opt-level 3, ThinLTO, overflow checks, no LLVM option, no added pass, published
library sources without edits.

Two of the three were found independently, each with its own harness and also without options:
[0x5a5ba50](../RE-006-node115-transport-4of4-dec24-forward-capture/README.md) and
[0x47855c0](../RE-006-node115-transport-4of4-dec24-codec-sampler/README.md). Those packets hold hashes, not bodies; this one also supplies the
placed bodies for the registry.

## Result

| Function | #115 extent | Bytes | Option of the earlier build |
|---|---|---:|---|
| lz4 counters of a stream (`Compression::get`) | `[0x4785a10,0x4785e0d)` | 1,021 | `-inline-threshold=205 -inlinehint-threshold=205` |
| lz4 timing sampler (`Compression::record`) | `[0x47855c0,0x4785a0a)` | 1,098 | `-disable-nounwind-inference` |
| drop of the 152-byte forwarding capture | `[0x5a5ba50,0x5a5bacb)` | 123 | `-force-import-all` |

All 1,874 bytes outside the 92 relocation fields are equal, and so are the frame instructions and the exception tables. Filled with the
destinations of #115, the three bodies equal #115 byte for byte. Two builds give the same functions, relocation lists, tables and named data.

## What stood behind the options

Observed in #115, and what the harness does instead:

- **0x4785a10.** #115 calls the hash table lookup out of line (0x476f010) and does not return the result pointer in RAX, while its
  neighbour, the traffic counters 0x4781450, does. LLVM drops that return only for a function that is private to its module and is only
  called directly. In #115 the function has four callers' sites in one function, the stream constructor 0x4784d00. In the harness
  `Compression::get` is private and called only by a constructor that is not generic; the traffic getter lives in another module. The
  lookup stays out of line because other users of `HashMap` keep the hashbrown module in its own codegen unit.
- **0x47855c0.** #115 computes the address of the port after the call of the hash function. LLVM moves it before the call when it can
  see that the hash function does not unwind. In the harness other users of `hash_one` keep that function in another codegen unit. The
  text `in` or `out` is an expression inside `format!`, not a variable of its own; a variable gives a frame of 0x500 instead of 0x4f0 bytes.
- **0x5a5ba50.** #115 has no landing pad for the release of the counter, and calls the drops of the receiver, the links and the counted
  sender out of line. In the harness all four are in the codegen unit of the capture, so LLVM knows that the counter's release does not
  unwind. The counted sender must be the **only** user of the task sender's drop: then that drop is inlined into it, and the counted sender is
  too large to be inlined into the capture. With a second user the capture has 185 bytes.

| Build of the same sources, plain rustc | 0x4785a10 | 0x47855c0 | 0x5a5ba50 |
|---|---:|---:|---:|
| #115 | 1,021 | 1,098 | 123 |
| crate `get` in 3 or 4 units | 1,011 | 1,107 | |
| in 5 or 6 units | 1,011 | **equal** | |
| in 7 units | 1,011 | 1,107 | |
| **in 8 units (this packet)** | **equal** | **equal** | |
| crate `cap` in **1** (this packet) or 2 units | | | **equal** |
| in 4, 5, 6 or 8 units | | | 170 or 175 |

## Assumptions and limits

- Codegen units, module boundaries and the unrelated functions (`bulk0`, `maps`, `hashes`, `channel_users`) are choices of the harness. They model the size of
  the node's crates, which is not known. The options are not needed; that the node was built without them follows only as the simpler reading.
- Names, the opaque observer (608 bytes, three written fields named) and the external functions `draw`, `create`, `update`, `close`,
  `report_lz4`, `report_traffic` stand for callees that are matched elsewhere or not modelled here.
- The message types in [cap/src](cap/src/messages.rs) come from earlier packets of this repository; only their drops matter.
- Fields whose basis in [records.json](records.json) is `read from #115` have a destination of the right kind but no independent support in this
  packet. Of the 92 fields, 47 lead to data and 22 to code whose
  compiled content equals that of #115, 5 are imports with the same name, and 18 are only read. Among the last are callees that this
  harness does not model exactly (drops of the receiver, links and counted sender; `lock_slow`; `format_inner`) and the panic Location of the sampler:
  #115 has `net_utils/src/tcp/lz4_stats.rs:68:18`, the harness its own path and line.

## Reproduce

From this directory, with an empty `CARGO_TARGET_DIR`:

    ./build.sh collect            # writes compiled/plain.json
    ./build.sh again              # a second build must give the same
    python3 -B verify.py --write  # fills the fields, writes records.json and placed.bin
    python3 -B verify.py --check --self-test

[offline.log](offline.log) holds the output. `register.py`, run from the root of the checkout, points the registry rows of [rows.json](rows.json)
at `placed.bin`; the old rows stay as `prior_candidate`. No gate and no owner changes.
