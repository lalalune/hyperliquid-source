# RE-001 #3906 — What occupies the 80 bytes before the lock at +0x68?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 2508a081da and the sibling lock-finalizers packet. ELF VAs.
Three rust-core drop functions compared, no gate requested.

## Reproduce

Run from the repository root with Linux x86-64, Rust and Cargo 1.95.0,
GNU binutils, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-foundation-header-index
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/header-index.log
cmp "$p/offline.log" work/header-index.log
make verify catalogue-check
```

For initial registration run verify.py with `--register` and then
`make catalogue`. build.sh records the locked offline dependency builds
and all compiler options. The two independent probe builds share those
dependencies. No captured or compiled image runs. The MIT layout probe
adapts RE-008-node115-consensus-identity-batch-17/source/messages.rs
to src/node115-base's L1Map. The earlier lock-finalizers probe reproduced
the caller but gave a 548-byte prefix destructor for this 226-byte FDE.

## Evidence

The call at 0x5a8e32b passes the field at +0x18. The next drop starts
at +0x68. At 0x5a44620 the capacity at +0 scales by 32 and the allocation
at +8 is freed through 0x64df4a0. The code negates the word at +0x20.
Overflow selects the tree. The ordinary path calls 0x585c920 at +0x72
and frees capacity times 408 on normal and exceptional exits. The tree
path builds iterator state on the stack and calls 0x52514e0 at +0xb0.

The ring destructor calls 0x57d9340 twice on cleanup paths (+0xff,
+0x12f). Its call at +0x13f handles the other slice via 0x57d9b70.
Each pair has a vector at +0x20 with stride 32. Both the slice loop
and the pair tail jump transfer the field at +0x38 to 0x57e26f0.
The tree destructor uses a 376-byte value stride, starts at node offset
0x168, and passes value +0x18 to 0x51c4200. Its guard 0x51bf770 uses
the same parent and iteration helpers. These paths support the inferred
32-byte key and 376-byte Header layout. Neither semantic type names nor
the contents of non-dropping fields are established.

## Implementation and comparison

Retaining a tree iterator drop pointer changes Index from 140 to 226
bytes with eight codegen units. Four units with the pointer reproduced
the outer FDE but yielded a 281-byte deque destructor instead of 344.
The eight-unit build reproduces the following connected set.

| Start | Exclusive end | Raw equal | Equal outside fields | Registration |
|---|---|---|---|---|
| 0x5a44620 | 0x5a44702 | 208/226 | 202/202 | Index |
| 0x57d9b70 | 0x57d9c07 | 137/151 | 131/131 | slice |
| 0x57d9340 | 0x57d936d | 38/45 | 37/37 | pair |
| 0x585c920 | 0x585ca78 | 316/344 | 304/304 | existing control |
| 0x52514e0 | 0x5251583 | 139/163 | 135/135 | existing control |
| 0x51bf770 | 0x51bf7fc | 129/140 | 124/124 | existing control |

bodies.bin contains only the first three linked bodies, in table order.
Of 422 bytes, 383 agree raw and all 370 outside 13 four-byte PLT32 or
GOTPCREL fields agree. windows.json pins the target and source hashes,
relocations and bindings. The checker follows repeated destinations,
RELATIVE addends and the unwind import. Every low-bit flip, including
in the checked displacements, and both one-byte extent changes fail.
offline.log records the FDEs, CFI and LSDA through the type table base
or call-site table. The two probe builds agree on all six bodies,
relocations and unwind comparisons. No CIE or whole-ELF claim.

## Remaining gaps

In this build the two Parent copies are 277 bytes each against 443 at
0x57e26f0 and 521 at 0x51c4200. The tree iteration helper is 958 versus
938 at 0x51e6650. No credit for these callees, allocator or panic
internals. The original build graph and flags remain unknown. Next test
whether retaining an independent drop of the inner signature maps
reproduces the different Parent inlining at 0x51c4200.
