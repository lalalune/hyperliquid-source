# RE-010 · Perpetual fill participants and sign changes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which users feed the two reconciliation passes? This packet fills the
0x23ed27a..0x23ed5c9 gap in the [size update](../RE-010-node115-exchange-perp-fill-size/).
The change covers `src/exchange/src/{perp_fill_size,perp_remainder}.rs`
and the integrated order sequence in `src/exchange/tests/trading.rs`.

## Binary observations

* The caller at 0x23ed295 gives 0x22f6d50 the same settled fill
  twice, an output pair of addresses, and a set at +0x1e8. The
  0x120-byte bid and ask sides have tag 1. 0x22f6d73 and 0x22f6f25
  read filled lots at +0x250. Bit 63 reaches the signed conversion
  failure at 0x22f71ad. Rust maps that stop to InvalidLayout.
* 0x22f6d8b adds lots to the signed bid position at +8.
  0x22f6f3d negates lots before addition to the ask position at
  +0x128. Each addition saturates and reports overflow separately
  via slot 0x64e4ea8. 0x22f6dba and 0x22f6f72 skip zero starting
  positions. The comparisons at 0x22f6dc0 and 0x22f6f78 skip
  unchanged sign classes. A nonzero position reaching zero or
  crossing it adds that side's address to the set. Rust uses the
  signed quantities and sign classifier from node115-assets.
* The two addresses at +0xf8 and +0x218 are returned unconditionally
  at 0x22f70be..0x22f7115. With the ordinary tag one initialized
  at 0x23eccc2, both enter the set at +0x158. Each descent compares
  20 bytes. Existing entries are skipped and new entries reach
  0x26dc590, also used by the first set. Nodes fit 11 addresses.
* 0x23edbc9..0x23edbfc moves the broad set to +0x6d8 and the
  position-transition set to +0x768. On a resting reduce-only
  order 0x23eebd3..0x23eec59 adds the owner to the broad set.
  0x23eef99 and 0x23efa2b start the separate walks. The two sets
  can have different membership even for a single fill.

## Replay

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-fill-effects/verify.py`
from the root with the offline cache. The verifier pins FDEs, input
digest, edges and output hashes. The replay interprets both insertions
from the caller after size subtraction to the status branch. It reuses
the same trees for successive fills. A separate entry at 0x23eec3c
supplies a resting reduce-only owner after transferring the descriptor.
It interprets the comparison loops, first allocation path, insertion and
split instructions, with contracts for allocation, comparison, copies
and logging. It compares ordered keys and diagnostic counts. Pointer
values and tree shapes are excluded. Inputs and raw streams are under
`work/exchange115/perp-fill-effects/`.

1,062 sequences supplied 6,832 fill inputs, including one signed range
stop, and 524 resting owners. 126 sequences reached height one.
2,045 signed addition diagnostics matched. All 13 byte edits were
detected. An initial four-byte region of the second user's address
was zero in case 0, hiding a shifted store. The same edit is detected
with the distinct prefixes in case 7.

The Rust order test opens opposite positions, then rests a full-position
reduction with omitted size. This alone adds the owner to the first set.
A 300-lot fill closes both accounts, inserting both addresses in both
sets. The maker description retains the original unspecified-size flag.
The comparison starts with supplied positions, quantities and ordinary
side tags. It does not cover the downstream size edits, cancellations,
arbitrary tree heights or a continuous replay of all exchange activity.
No acceptance gate changed.
