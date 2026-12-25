# RE-006 #3915 · node #115 element and adjacent write

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker nested-orderbook-031, base `ee38fbde8dec62a8a014d28f7267553dfddc16a7`.

## Question and observations

The [element argument](../RE-006-node115-element-argument/README.md)
packet identifies the 8+1+167 assembly in 0x55defd0. The
[producer survey](../RE-006-node115-argument-producers/README.md)
follows the earlier copy to sp+419 and describes consumption in place.
Does the gate's 20-byte scratch at sp+410 reach the driver, and what
happens to the bytes immediately after the element?

All offsets below are hex relative to the current rsp. Starting at
0x55e02eb with payload P at +98a, follow the unsigned branch at
0x55e0346 for tag 1. The ff-byte copy to +419 is followed by two
10f-byte copies via +798 to +5e1. The latter include the qword from
+1b8 and flag from +2f. The first replay encountered an unassigned
read at +521. Seven bytes [+521,+528) now carry unknown labels.
Neither checked output contains those labels.

On the nonzero flag path the stores at 0x55e134e and 0x55e135e
replace [+410,+424) with data from +260 before the call through
0x64e64a0. On AL nonzero, 0x55e13a5 and 0x55e13b8 copy +5e1 to
+a89 (ff bytes), then +a89 to +410 (df bytes). The zero flag arm
does the same at 0x55e13da and 0x55e13ed. Both use the memcpy slot
via r15. This overwrites the gate scratch before the final read.

| Destination | Provenance on both selected paths |
| --- | --- |
| rcx = sp+798 at 0x55e15ab → 0x4dd2ca0 | r12 qword, low byte from +30, P[0,a7) via 0x55e1425 |
| pointer loaded from +80 at 0x55e142b | P[a7,df) via three 16-byte transfers and one qword at 0x55e155e..0x55e1595 |

The 56-byte write precedes the driver call. P[df,ff) is outside both
writes. The driver saves rcx at 0x4dd2cb1. The replay also stops at
the gate rejection edge and the common zero-return block for tags
2, 3 and 4 (fixture +240 = 3).

## Interpretation and limits

The dependency-free child at `src/node115-priority-three/element-argument`
models prefix preservation for an already assembled f8-byte input.
Its two Rust tests exercise that adapter. The parent manifest declares
no child dependency. This site establishes a b0 image and a separate
38-byte write, without establishing a contiguous f8 input, production
Rust linkage, order type, price/time priority or a complete transition.
Coordinator candidate is a data binding on the existing caller edge only.
No new FDE membership, implementation bytes, masks or gates requested.

The verifier decodes two actual .eh_frame records and full instruction
ranges, then interprets a bounded subset of the caller from the stated
cut point. Fixtures assume a valid frame, disjoint side storage with
initial zero head, ordinary SysV returns, standard memcpy and a gate
that preserves the staged source. Its AL is supplied. No proof of
entry reachability, gate semantics, alternate cleanup paths, unwind
behavior, complete driver behavior or binary equivalence. No node execution.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32. Run from repository root.

```sh
make doctor
make verify
rustc +1.95.0 --edition 2024 --test src/node115-priority-three/element-argument/src/lib.rs -o work/031child
work/031child
p=research/work-items/RE-006-node115-nested-orderbook-031-proof
python3 "$p/verify.py" > work/031replay
cmp work/031replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two delivery paths, four stop controls and three
in-memory instruction corruptions after authentication. Shortening
either df copy by one breaks the side write while the element still
passes. Shortening a7 by one breaks the element.

Runtime logs: [offline.txt](offline.txt) records verifier stdout.
Copy rows give call VA, source, destination and length in hex.
