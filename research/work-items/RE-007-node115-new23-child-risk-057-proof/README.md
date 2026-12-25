# RE-007 #3916 · Two side margins feed zero-position excess in node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db. MIT. Static, non-UI.
This packet adds only this account, verify.py, offline.log and their relative manifest.

## Candidate for coordinator review

Caller FDE [0x2ed5b30,0x2ed62d8), 1960 bytes, no overlapping registered
window or extent mismatch on this base. Record the two calls at 0x2ed5cf9
and 0x2ed5d24 to risk window node115-risk-side-margin-swap-4483920
and the conditional data edge to assets 0x2f018d0 at 0x2ed5e89.
No new byte credit, module ownership, gate or linked equivalence claimed.
The verifier expects the uncovered baseline for this caller.

The [parent](../RE-007-i3916-risk-side-margin-swap/README.md) compares the
callee. [Funding debit](../RE-010-node115-exchange-perp-trade-limits/funding-debit/README.md)
covers a different call at 0x4480c14. [Registry selection](../RE-007-node115-nested-dex-registry-009-proof/README.md)
reaches this adapter and leaves its use of the row open. The #115 seed
catalogue provides no inferred address seeds. The FDE TSV entry 43016
agrees with the raw unwind parse. No claim of exhaustive xrefs.

## Observed in the ELF

* RSI is saved in R15. Entry RDX is saved at stack +8. A separate R12
  copy is reduced by a multiple of 10000 for the checked 96-byte row
  lookup at context +0x150, field +0x20. Both calls reload the original
  RDX. They take context +0xa8 and identical 16+4 byte copies from stack
  +0x10, which can contain the incoming key or an alternate global key.
* A single RIP load at 0x2ed5ce8 resolves RBP via R_X86_64_RELATIVE
  at 0x64e8b38. Both calls are FF D5. ECX is 0 then 1. In the registered
  callee BL indexes qwords +8 and +16 of the position bucket. The first
  RAX survives in R13 across the second call. The two returns land in
  order at stack +0x128 and +0x130. Both calls precede the two calls to
  0x2ef3f00, whose context instead points at +0x118 (incoming R8/R9).
* State helper 0x42051d0 writes at +0xd0. Its qword +16 is copied to
  stack +0x88. Only zero takes the edge at 0x2ed5db6 to 0x2ed5e13.
  The other successor cannot reach 0x2ed5e89. Thus the two margins are
  computed even when this use is bypassed on a normal in-bounds path.
* On zero, 0x4479470 gets the same key, mode 1 if state dword +0 is
  zero or 4 otherwise, and the byte at context +0x509. CMOVG selects
  the signed positive part of its result. The three pointers passed to
  0x2f018d0 address that amount, the incoming R8/R9 pair, and the two
  margin returns respectively. The packed subtraction uses those limits
  in order. The two doubles at stack +0x90/+0x98 reach output +0x38/+0x40
  via XMM6/XMM5, including spill and reload around the optional copy.

## Interpretation and limits

The registered assets peers for state, net account value, size and
[excess](../RE-004-i3908-b8-conversions-and-errors/README.md) supply the
semantic names. On the ordinary representable zero-position path this
means each lane reports the positive excess of adjusted nonnegative
account value over that side's swapped margin in millionths, divided
by 1,000,000. The optional signed adjustment follows the initial clamp.
No buy/sell labels, upstream adjustment semantics, overflow behavior
or complete nonzero-position formula inferred here.

The verifier decodes six FDEs, checks five registered peer hashes,
walks direct branches with call fallthrough except terminal unwind resume,
and checks dominance and bypass. This overapproximates reachability on
failure paths. No exception edges are modeled. Symbolic transfer covers
0x2ed5cca through the pair and size calls to 0x2ed5dad. Other checks are
focused operand and CFG checks. Assumes SysV callee saves and that helpers
respect their storage boundaries. The first CFG attempt followed the
terminal unwind call outside the FDE. The verifier now checks that
specific PLT exit. A one-bit corrupt addend in an in-memory copy of
.rela.dyn must fail binding independently of the file digest.

## Offline replay from repository root

    p=research/work-items/RE-007-node115-new23-child-risk-057-proof
    python3 "$p/verify.py" > work/057-replay.log
    cmp "$p/offline.log" work/057-replay.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier uses Python, Capstone 5.0.7, pyelftools, ar and a fresh
temporary target under work/. In src/node115-risk-side-margin-swap it runs
`cargo +1.95.0 rustc -q -j2 --release --offline --locked --manifest-path bin/Cargo.toml --bin recon -- --emit=obj`.
The actual recon main inlines anchor and takes the library symbol's
address via GOTPCREL at offset 54. This is a harness reference. The
node caller is established independently above. The log gives both
object sections in hex and their ELF relocations. The 650-byte library
body differs in 42 raw bytes, all inside 12 four-byte PC32, PLT32 or
GOTPCREL fields. All 602 other bytes agree. No target operands inserted.
The reserved predicate and alert sink remain stand-ins. No binary run.

Baseline make doctor passed. make verify exited 2 in verify_packets.py
with a digest mismatch for ../../../src/exchange/src/perp_trade_limits.rs.
On ad6844e07f14ab6dfd197ca8284240c0fc5a440e it reported
src/evm-rpc/src/handlers.rs. Before Boat
fast-forwarded from 989d665b6bf56d0d1cff0bdaa12b744fb720b766 the same
check reported src/node115-frame-stream/src/lib.rs. All three failures were
outside this packet. Only isolated replay and manifest checks are claimed.

## Catalogue replay

The generated catalogue now reports raw equality counts without individual
difference offsets. The verifier pins the original offsets and source hashes
from the comparisons at the tested base above. The offsets were independently
recomputed from the registered sources and the #115 ELF at
`807ef31987294b680d43fd5479daa599a665f3a6`.
The original library body in `RE-007-i3916-risk-side-margin-swap/bodies.bin`
agrees with the rebuilt object, including its 42 raw differences. The
four asset peers use their registered counts after checking target hashes
and full extents. Recomputing their original `bodies.bin` comparisons gave
13, 59, 24 and 36 differences for state, net value, size and excess.

For a byte-identical log, mount the repository at the original Linux path
`/var/tmp/hl115/new23-child-risk-057/tree` and run from that root.
An initial replay at `/isolated` passed every verifier check but `cmp`
failed. Only compiler-generated name hashes on 16 lines differed.
Both raw code sections, all relocation offsets, kinds, addends and the
42 differing byte positions agreed. Repeating the same build at the
original path reproduced even the symbol names, without filtering.

The replay used Linux x86-64 under emulation with Python 3.12.16,
Capstone 5.0.7, pyelftools 0.32 and Rust 1.95.0, offline.
The commands above reproduced `offline.log` byte for byte, including
the negative controls. The original repository-wide check results above
are retained. This replay covers only the packet and its stated inputs.
