# RE-007 #3916 node #115 user_time_l1 caller binding

Linux x86-64, ELF VAs, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base and reference revision `ad6844e07f14ab6dfd197ca8284240c0fc5a440e`.
Packet only. The question is which state bytes and which indexed owner reach
`user_time_l1::Holder::touch` from outside the reconstructed child.

## Observations

The RE-001-node115-function-owners table gives the three large functions
dex-registry leads by inlined locations and the child a risk inventory lead.
The byte catalogue registers the child under risk and the two history
wrappers under assets. No registered code window covered the three call
sites in the catalogue inspected at 989d665b6b. The seed list is empty.
RE-007-i3916-risk-user-time-touch already found the GOT sites and described
the first vector. Its child at src/node115-risk-user-time-touch/l1 depends
on indexmap 2.10.0. The parent harness supplies no state binding.

The new backward slices give these results. S and k are entry RSI and RDX
of each large function. The late unsigned guard compares the same k to
the length. The fallthrough passes RDI = load64(S + pointer offset) +
0x510*k. RDX points to a stack copy of S[0x60..0x6c], read after the
preceding loop, before the guard. The saved pointer crosses many calls.
This is a fresh read, with no assumption that earlier state values persist.

| FDE start | touch site | pointer / length | saved S+0x60 at RSP+ | copy at RSP+ |
|---|---|---|---|---|
| 0x2bf2ed0 | 0x2bf6c92 | 0x7c8 / 0x7d0 | 0x590 | 0xd0 |
| 0x54cfa90 | 0x54d3ad2 | 0x1338 / 0x1340 | 0x508 | 0x570 |
| 0x54d57b0 | 0x54d9797 | 0x7c8 / 0x7d0 | 0x508 | 0x570 |

The sole relative slot 0x64e7a00 connects these FF 15 calls to 0x447ebf0.
There RBX retains entry RDX across the call to 0x4717ed0. The returned
record gets bytes 8..12 at +0x70 and 0..8 at +0x68 on each store path.
Independent corroboration comes from RE-004-i3908-p02n-history-window.
The registered wrappers pass k=0, then on their success paths read the
same three words and corresponding vector pointer. In particular 0x54df4b4
calls 0x54cfa90 despite the second catalogue label naming 0x54d57b0.
For coordinator review, the three sites above are binding candidates only.

## Comparison and limits

The verifier reads the saved Rust objects' body extracts and relocation
lists from the two named packets. Raw differences are 74/1154 and 76/1154
for the wrappers and 30/500 for touch. Only the existing offset/width
ranges in windows.json and records.json are excluded for the outside-field
check (92, 92 and 32 bytes respectively). Each wrapper's +0x25 PLT32
field for check has three differing bytes. The log records both encodings.
No operands are linked or patched. No new compilation, matched bytes,
ownership changes or gate credit. Other relocations remain unresolved.

Block time and context are inferred names from the history peer. This
does not identify the full record type, prove liquidation semantics or
show that every invocation reaches touch. The verifier checks actual
PC-relative FDE records against the TSV, follows normal direct branches
from entry, and requires agreement of reaching definitions across joins.
It models SysV call clobbers and fixed RSP spills, assuming no indirect
alias writes to the tracked spills or snapshot by callees. It excludes
unwind paths and does not enumerate arbitrary indirect calls. Next trace
the producer of the consumed user set.

## Offline replay from repository root

Python 3.12.3, Capstone 5.0.7 x86-64 Intel detail, pyelftools 0.32.
The log includes instruction bytes, six in-memory corruption checks
(changing the stride and time displacement separately per caller), and
the resulting rejected expressions. No captured code is executed.

```sh
p=research/work-items/RE-007-node115-new23-child-risk-062-proof
python3 "$p/verify.py" > work/062-replay.log && cmp work/062-replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-007-i3916-risk-user-time-touch/verify.py
```

The prior verifier passed 468/468 non-relocation bytes and 3 controls.
`make doctor` passed. `make verify` stopped in verify_packets on an
unrelated digest mismatch for src/evm-rpc/src/handlers.rs on the tested
base. The earlier 989d665b6b checkout stopped on src/node115-frame-stream/src/lib.rs.
