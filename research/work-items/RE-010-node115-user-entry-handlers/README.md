# RE-010 · User entry handler in three router copies (relocation-qualified)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. Static offline analysis
and rustc 1.95.0 rebuilds only; the node is never executed. Issue #3924.

## Result

`main.rs` builds with rustc 1.95.0 (`-Copt-level=3 -Coverflow-checks=yes`, 16 CGUs, thin LTO) into
three 534-byte bodies, one per monomorph. Each equals its #115 copy byte for byte outside four declared
relocation fields (16 bytes), so each copy has 520 raw-equal bytes. The rebuilt bodies
(`rebuilt-a.hex`, `rebuilt-b.hex`, `rebuilt-c.hex`) are the window sources; the relocation fields stay
zero in them. The destinations are decoded from the target and checked for kind (GOT slot with a
GLOB_DAT entry, or a direct call to an FDE start); they are never written into a body.

| Copy | Router call | Layout | Map field | memcmp | binary_search_by | check | insert |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `0x2962880` | `0x2bdbb5c` (direct `0x2bdbaa0`) | c | +0x3968 | GOT `0x64dfb50` | `0x24c53b0` (492 B) | `0x2c59480` (1243 B) | `0x2dc20c0` (1289 B) |
| `0x50a57e0` | `0x55f9a58` (timed `0x55f99b0`) | b | +0x3968 | GOT `0x64dfb50` | `0x57f8390` (492 B) | `0x55cf5d0` (1115 B) | `0x4dd37f0` (1308 B) |
| `0x50a5a00` | `0x55fab28` (timed `0x55faa80`) | a | +0x44d8 | GOT `0x64dfb50` | `0x57f8390` (492 B) | `0x55cfa30` (1115 B) | `0x4dd37f0` (1308 B) |

`verify.py` also requires that every rebuilt relocation symbol reaches one target destination and that
distinct symbols reach distinct destinations. The direct copy reaches different callee bodies from the
timed copies, so it is built as its own monomorph (`DirectState`) instead of reusing the timed
callees. Only the three handler windows are claimed; no callee is credited here.

## Observations (from the node bytes)

* Arguments: output, action, user (20 bytes, passed by address), exchange state.
* The action word at +0 is compared against the length at state +0xb8: not below it gives status
  0xfa; a nonzero word gives 0x101.
* The state map (two representations: a deque with its capacity niche, or a B-tree with root at +8
  and height at +0x10, as in `RE-010-node115-override-lookups`) is searched for the user. The B-tree
  search is inlined (20-byte keys at node +0xb8, `len` at +0x196, edges at +0x198, `memcmp` through
  the GOT). The deque arm calls `VecDeque::binary_search_by`. A hit returns status 0x102.
* Not found: `check(out, state, user copy, 2)` runs; a rejection is copied out (tag 0x0f).
* Success: `insert(map, user copy, 0, flag)` with the action byte at +8, then success tag 0x0e.

## Inferences

* Map values are 16 bytes (B-tree values fill node +0x8..+0xb8; deque stride 40 = 24 + 16). They are
  modelled as `Entry { n: u64, flag: bool }` because insert receives `(0, flag)` as a scalar pair.
* The 2 passed to `check` is a kind or class argument; its meaning is not established.

## Unknowns

* Field and type names (`Args`, `Entry`, `check`, `insert`, `State`) are a model. The meaning of the
  0xfa, 0x101 and 0x102 statuses and of the action fields is not established.
* Why the direct and timed callees differ in size is not established; `State::K` only keeps the two
  monomorphs distinct in the rebuild.

## Negative control

`verify.py --negative` replaces the deque `binary_search_by` arm with a linear `iter().any(..)`; the
body grows to 749 bytes and is not relocation-qualified.

## Reproduce

    python3 research/work-items/RE-010-node115-user-entry-handlers/verify.py
    python3 research/work-items/RE-010-node115-user-entry-handlers/verify.py --negative
    python3 -m pytest -q tests/test_action_dispatch_user_entry_115.py

`offline.log` holds the raw output of these commands.
