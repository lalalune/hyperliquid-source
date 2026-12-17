# RE-006 #3915 · Two filtered key streams into one orderbook operation

Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `33442bde49da684d88d5f1572f0bed9e17e15c52`. Static only.
Can the two extensions called by 0x2d34a60 use the existing independently
written [wave 5 Rust](../RE-006-i3915-orderbook-extend-filter-wave5/main.rs)
and its helper bindings unchanged?

## Observations

| Reachable caller offset | New half-open .text FDE | Pair stride | Filter word in pair | Slow iterator | Reserve |
|---|---|---|---|---|---|
| +0x25f | 0x233ca60..0x233cbfb | 112 | +8 | 0x238ffe0 | 0x231e050 |
| +0x48a | 0x233c630..0x233c7cc | 96 | +24 | 0x2385d50 | 0x231e050 |

At +0x30..+0x44 the caller stores rdx/rcx and a pointer to this pair
at rsp+0x38. Both iterator contexts point there via their +0x48 slot.
Both calls use rdi = rsp+0x18, initialized to the vector words (0,8,0).
At extension +0x45 the contiguous path advances by one pair. Tag 1
requires the field at +0xa4 to equal the predicate payload at +8.
The slow path at +0x133 returns separate key and value pointers and
tests value +0 or +16 at +0x14d. Accepted keys append at +0xc5.
The caller skips empty output at +0x4a5. Otherwise it scales length by
eight and walks the vector at +0x4c0, passing each key in rdx at
+0x4e5 to 0x2d32af0, which forwards it in rcx at +0x48 to 0x2d2d020.
Order IDs and user filter are interpretations from wave 5. The code
establishes the widths, predicate and data flow independently of names.

## Implementation and comparison

Two fresh locked offline builds of the wave 5 binary use rustc 1.95.0,
edition 2024, release opt-level 3, ThinLTO, 16 codegen units, save-temps.
The verifier selects the two extend_desugared specializations and checks
object bytes, relocation records and frames across builds. Each has two
R_X86_64_PLT32 fields. We use the symbol-to-foundation window bindings
already used for 0x233c7d0 and 0x233c2d0, validate their target hashes
and extents, and write S-4-P into the object fields. No target body bytes
supply displacements. Those prior windows receive no new credit.

Before placement 809/823 bytes agree, with seven differences per body,
all within relocation fields. After placement 2/2 complete FDEs agree
raw (823/823, zero masks, zero unmatched). No RIP-relative data or
indirect calls in either body. The CIE and FDE match except the FDE's
CIE reference and initial PC, checked by resolution. Neither has LSDA.
Truncation, a changed CFI byte, and mutations of stride, filter offset,
capacity branch and each call operand must fail for each body.
[windows.json](windows.json) records input hashes, unplaced object bytes,
frames, offsets, bindings and placed hashes. [bodies.bin](bodies.bin)
contains the placed builds in table order.

## Reproduce

From the repository root on Linux x86-64 with Capstone 5.0.7 and
pyelftools 0.33, run the following. Only reconstructed Rust tests run.
The two tests exercise representative layouts and iterator variants.
They do not establish node execution behavior.

```sh
p=research/work-items/RE-006-filter-pair-233c630
b=research/work-items/RE-006-i3915-orderbook-extend-filter-wave5
python3 -B "$p/verify.py" > work/filter-pair.log
CARGO_TARGET_DIR=$PWD/work/i4tests cargo +1.95.0 test --offline --locked --jobs 4 --manifest-path "$b/Cargo.toml" -- --test-threads=1 >> work/filter-pair.log
cmp work/filter-pair.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation used `verify.py --write`. Main registered the two
targets in `exact-copies.json` (166a594cb0) during this lane's work.
This packet independently rebuilds and places them, checks their
existing windows and adds caller and frame evidence. The local
windows in `windows.json` are comparison records only. No duplicate
registration or additional coverage claimed.

No claim for transitive
helper identity, caller or consumer reconstruction, vtables, all orderbook
extents or linked ELF layout. Identity remains open. Next trace how
0x2d2d020 consumes the key and which branch changes book state.
