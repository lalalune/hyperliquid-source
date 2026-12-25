# RE-007 #3920 · Registry inputs to book refresh on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base 8833ec0d4ced1464d27f3c704c078e0b3067a8c1.
All addresses are ELF virtual addresses. Field offsets below are hex.

Which records and returned ranges reach the seven arguments of
`dex_registry_book_refresh` in src/node115-dex-registry-book-refresh/b?
The [registered wrapper](../RE-007-i3916-dex-registry-book-refresh/README.md)
names the caller and models a, b, c, d as placeholders. The
[assets gate](../RE-004-interest-limit-115/README.md) identifies the indirect
call and aggregate. This packet connects them across the unregistered caller.
The RE-001 function-owners owners.tsv.gz rows mark caller and wrapper as
dex-registry leads, gate as assets. The caller also has exchange evidence.
The catalogue has no seed addresses and no registered window covering 0x2bf3401.

## Observations

Let R be incoming RSI of 0x2bf2ed0, i incoming RDX, S post-prologue RSP.
On ordinary direct CFG paths to 0x2bf3401 both unsigned bounds must pass.
0x2bf2eec checks i against [R+7d0], 0x2bf30bc checks the saved same i
against [R+3ad0]. Their jae exits go to 0x2bf7c57 and 0x2bf7d5d.
The imul and shl in [offline.log](offline.log) give two distinct records
A = [R+7c8] + 510*i and B = [R+3ac8] + 200*i.

At 0x2bf3165 the RELATIVE slot 0x64e79c0 selects 0x447ab80 with
(RDI, RSI, RDX, RCX) = (S+5c0, A, S+250, B). S+250 holds a 104-byte
copy from caller-entry RCX. The return sequence at 0x447ad3f copies the
post-processing lists into S+5c0. At 0x2bf316b..0x2bf31e1 the caller
separates the leading 80 bytes from the final 24. This matters because
S+5c0 is then reused for the old A+4f0 value at 0x2bf32e4.
The branch through 0x2bf3230 also passes S+880 to 0x2ceb900.

| Refresh at 0x2bf3401 | Origin | 0x2d193f0 argument field via 0x274fb4f |
|---|---|---|
| RDI | A | +48, also receiver A+148 |
| SIL | byte [R+b9a] | +74 |
| RDX | S+250, three dwords from R+60,+64,+68 also stored at A+4f0,+4f4,+4f8 | +68 through +73 by value |
| RCX (a) | S+880, result [0,50) | +38 pointer |
| R8 (b) | B, also gate RCX | +50 pointer |
| R9 (c) | address R+b9b adjacent to mode | +58 pointer |
| outgoing [S] (d) | S+5a0, result [50,68) | +60 pointer |

The same A+148 is passed in RSI at 0x2bf33b4 before refresh.
The wrapper reloads d at stack offset 100 (return address, six pushes,
c8 local bytes). Both wrapper branches agree on all listed destinations.

## Interpretation and limits

A and B appear to be paired per-DEX records. The scalar stand-ins in the
child model carry addresses at this site. Exact Rust types, lifetimes,
timestamp semantics, and pointee contents after intervening calls remain
open. In particular the proof tracks explicit copies and addresses, with
no guarantee that 0x2ceb900 leaves the first range unchanged. Follow that
callee before assigning ownership. No inference about allocator identity
from this edge. The child declares tikv-jemallocator =0.6.0 and its registered
object already records the sdallocx GOT field.

verify.py decodes actual .eh_frame PC-relative extents checked against
work/index/node-115-fde.tsv coordinates and disassembles each whole extent
with Capstone x86-64 detail. It intersects reaching definitions at joins,
kills volatile registers on calls and tracks explicit stores by address
and width. It models fixed post-prologue stacks and the observed moves,
stride operations and result convention. Register aliases share a token.
It assumes SysV preservation and distinct storage for tracked bases.
Path counts include infeasible branch combinations. No indirect jumps,
unwind edges, hidden writes via aliases, general instruction semantics or
whole-image caller uniqueness are proved.

## Evidence

Change types: non-ui

Test results: Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32.
Run from repository root with the authenticated image available.

```sh
p=research/work-items/RE-007-node115-new23-child-dex-registry-032-proof
python3 "$p/verify.py" > work/032again && cmp "$p/offline.log" work/032again
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Proof of change: one previously unbound caller site, seven arguments.
The unchanged parent rustc 1.95.0 object has 428/450 raw equal bytes.
All 22 differences lie inside the six recorded four-byte relocation fields
listed in the log (addend -4 each). No patching or new compilation.
No new implementation bytes, registry edits or gate credit. Controls flip
one bit of the actual in-memory RELA addend and separately substitute a
wrong final lane in the analysis state. Both must fail for named reasons.

Runtime logs: offline.log is the byte-stable verifier output. README.md,
verify.py, offline.log and their relative MANIFEST.sha256 are the only changes.
No node execution. make doctor passed. make verify stopped in verify_packets
on src/node115-frame-stream/src/lib.rs digest mismatch on the evidence base.
Earlier f9da05f51b stopped on src/node115-agent-erase-state/nonce.rs.
An intermediate run timed out. During development the return check exposed
missing Capstone WRITE flags on movups stores, handled by destination form.
Full suite and integration checks remain with the reviewer.
