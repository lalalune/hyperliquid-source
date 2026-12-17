# RE-010 · #3919 exchange · Which fill users closed or reversed?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test baseline `e82e01c85521bdf1c1f728575accd52a9adaf19d`.
PR 11149 snapshot `aa3f809232a9bc21b84802f8733004e7b913e34c` supplied
the address lead via git show. Its fill-size file was present in snapshot
root `224d1a3020521d27d75dfd5ea79575ed3e97e55c`. No snapshot code ran.
Main had quantity primitives but lacked this paired exchange step.
The new `src/exchange/src/perp_fill_size.rs` (SHA-256
`caacdfa1f9b469d6fd255a41be7303cf1e250e3fe5ec1908f08793c6631db081`)
uses those primitives, exported through one declaration in `src/lib.rs`
of the exchange crate.

## Static observations

ELF VAs in offline.log. In the parent packet's match loop, 0x23ed1e4
loads rsp+0xf20 for both remaining-size subtractions. At 0x23ed295
RSI and RDX both point to rsp+0xcd0, so +0x250 is that same size.
RCX points to rsp+0x1e8. RDI points to the 40-byte result read as
two 20-byte values from rsp+0x788 and +0x79c.

The direct call, return at 0x22f7129 and out-of-line branches support
the inspected unwind interval [0x22f6d50,0x22f71d2).

| Input offset | Tag equal to 1 | Signed old size | Delta | Key | Insert call |
| --- | --- | --- | --- | --- | --- |
| first | +0 | +8 | +lots | +0xf8 | 0x22f6efa |
| second | +0x120 | +0x128 | −lots | +0x218 | 0x22f70af |

Each tag gates its own high-bit check and signed add. A set high bit
branches to 0x22f71ad. Overflow blocks 0x22f7143 and 0x22f7178 clamp,
call via 0x64e4ea8 and rejoin classification. Positive, negative and
zero map to 0, 1 and 2. A zero old size or equal classes skip insertion.
The 20-byte memcmp equality branches at 0x22f6e86 and 0x22f7035 also
skip insertion. The empty-tree path at 0x26dc5fc writes the key and
increments the count. Both keys reach the output at 0x22f70be even
if neither tag matched.

## Interpretation and limits

Bid then ask follows the positive then negative position deltas.
Option models tag equality and BTreeSet models unique membership.
This differs from assuming both positions always exist. Whether the
caller can supply two absent positions is open. InvalidLayout represents
the high-bit failure edge locally. No panic ABI, allocator, tree splits,
diagnostic internals, binary equality or progress gate claimed. Next trace
the producer of both tags before wiring this into full settlement.

## Reproduce from repository root

```sh
p=research/work-items/RE-010-node115-exchange-perp-match-entry/fill-users
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/probe.sh" | diff - "$p/offline.log"
bash "$p/tests.sh"
```

GNU binutils 2.42 disassembly and relocations are in offline.log.
The probe checks selected opcode bytes and rejects a changed ask negation
in memory. No target execution or byte normalization. before.log and
tests.log retain stdout from the same locked offline Cargo command with
the module declaration absent then present. Zero tests selected before,
four passed after, including absent tags, high-bit rejection, duplicate
membership, exact closes, reversals and two independent saturation events.
No full exchange or node integration test.
