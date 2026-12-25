# RE-007 #3916 · Deficit reserve failure diagnostics

Risk, shared rust-alloc, rust-core and rust-std dependencies. Linux x86-64
node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 400342a00ab839eb4f642e0501a7206f15f05e9a. Offline static observations.

## Reproduce

From repository root use the locked src/node115-risk-deficit-consume builds
from [linked-consumers](../linked-consumers/README.md), rustc 1.95.0
(59807616e), LLVM 22.1.2, Python 3.12, Capstone 5.0.7, pyelftools 0.33.

```bash
d=research/work-items/RE-007-node115-risk-deficit-consume
bash "$d/linked-consumers/link.sh" work/risk-consume1 work/risk-consume2
python3 -B "$d/deficit-growth/growth.py" work/risk-consume{1,2}/release/recon | cmp - "$d/deficit-growth/result.json"
python3 -B "$d/deficit-diagnostics/diagnostics.py" work/risk-consume{1,2}/release/recon | cmp - "$d/deficit-diagnostics/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest tests/test_risk_deficit_{consume,collect}_115.py -k committed -k records -k corrupted -k manifest
```

## Evidence

The growth replay stops at the dispatch from 0x141e264. In both
byte-identical linked builds the two arms continue as follows (target
ELF VAs, Rust names inferred from linked symbols). See result.json for
all instruction bytes, dynamic bindings and full FDE extents.

* Zero discriminator reaches 0x141e280, 0x1680e80, 0x5c826c0 and
  0x5c78380, then directly calls the panic closure at 0x5c812d0.
* Nonzero reaches 0x141e251, 0x5c827a0, 0x5c9af00 and 0x5c78370,
  then directly calls the OOM closure at 0x5c81140. The first two
  functions swap the argument pair twice, preserving alignment and size.

The immediate 0x23 at 0x141e292 is consistent with a tagged length
2*17+1. Compare only the 17 bytes of "capacity overflow" at 0x456d73.
The following byte differs (target 0x61, linked 0x00). The separate
location at 0x63f3cf0 is 24 bytes, length 80, line 28, column 5.
Its zero file word requires RELATIVE at 0x7c80, binding the full rustc
59807616e1fa2540724bfbac14d7976d7e4a3860 library/alloc/src/raw_vec/mod.rs
path at 0x44a7ae. No captured execution.

## Implementation and comparison

Eight complete functions, 152/184 raw and 184/184 after eight call
displacements and two RIP-relative data references. Eight FDEs match
173/224 raw and 224/224 after CIE distance and PC placement. Seven
RELA records match 113/168 raw and 168/168 with slot and addend low
words placed. Three data spans match 121/121 raw. No masks.
All 697 single-byte flips and 40 shifted bindings rejected. Both
replays matched and eight focused tests passed (tests.log).

## Results and limitations

No new code credit or gate. Controller overlap candidates include the
location and path above, eight 28-byte FDEs at 0xca71ec, 0xca7224,
0xcc3104, 0xfe18a4, 0xfe2524, 0xfe10f0, 0xfe110c and 0xfe1888,
and the seven 24-byte relocation target_va records in result.json.
The short-backtrace calls establish entry bindings only. Closure bodies,
hooks, jemalloc internals and integrated producer identity remain open.
Next compare the two closure bodies and their data dependencies.
