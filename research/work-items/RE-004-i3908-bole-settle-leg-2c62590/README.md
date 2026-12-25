# RE-004 (#3908): node #115 bole settle-leg closure 0x2c62590 (650 B, relocation-qualified match)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
FDE 0x2c62590..0x2c6281a. Owner table: lead component:assets. The two call sites are 0x2c6238a and 0x2c62399.

## Result

| what | value |
|---|---|
| bytes outside relocation fields | 622 / 622 equal |
| relocation fields | 7 (28 B), each reaches the destination of its symbol |
| raw-equal before linking | 623 / 650 |
| exception table (LSDA) | 24 / 24 B equal |

The earlier state of this packet was partial (651 B, 135 of 138 instructions in any order).

## Observed

* The closure is `fn(env, op) -> u64`. The call sites pass op 3 and op 0. The env holds state, user, token, a bool,
  the bole slot and the reserve map, all six loaded at entry in this order.
* The request goes by pointer to the direct callee 0x2762570 with state+0x670: +0 None, +0x10 op, +0x20 state+0x80,
  +0x28 reserve map, +0x30 token, +0x38 bole, +0x40 12 bytes of state+0x60, +0x4c user, +0x60 `(b * 2) ^ 2`,
  +0x61 `b ^ 3`.
* 0x2762570 replaces a null bole pointer by a lookup, copies a 0x118-byte result, tests its byte at +0x110, and
  with tag 3 writes a one-byte code (10 or 12) at +8.
* Tags 3 and 2 return 0. Otherwise the old bole is dropped and replaced, the 0xb0-byte reserve is inserted under the
  token through 0x2dc3900, and the u64 at +0x108 is returned.

## What closed the difference

* The result is 0x118 bytes, not 0x110: a flag byte follows the amount. This moves the result, the request and the
  spilled amount to the stack slots of #115.
* The request is a struct with the default Rust layout, declared `now, user, token, op, limit, side, level, meta,
  reserves, bole`. rustc stores the fields in this order and its layout gives the offsets above; the former
  `repr(C)` model stored them in offset order.
* All captured values are read before the body, and `&state.engine` is formed before the two flag bytes.

## Inferred, not proven

Names are placeholders. `limit` as an `Option<u64>`, the 32 bytes between bole and amount, and the meaning of the two
flag bytes are assumptions that the bytes allow. `drain` in the harness is a build device: a second consumer of the
positions tree.

## Not reconstructed

0x2762570 (774 B) is an opaque stand-in here. Its body is not matched and gets no credit; its relocation is bound only
by the call position. 0x2dc3900 and 0x2444fa0 are registered in other packets.

## Reproduce

    python3 research/work-items/RE-004-i3908-bole-settle-leg-2c62590/verify.py --rebuild --self-test

Needs rustc 1.95.0. The build is offline and locked, and every dependency is a path under src/. Harness source is
clean-room Rust under MIT. The node is only read, never executed.
