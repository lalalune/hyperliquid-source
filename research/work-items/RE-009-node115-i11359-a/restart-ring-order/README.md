# RE-009 #11359 · Restart owner ring order

Storage / ABCI, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 93d4d00d4c941e6add9cab8a8baf2648b10a5b00. Static analysis only.

## Evidence

[Caller evidence](../restart-drop-pairs/README.md) connects the saved child
to ELF VAs 0x18802e0 and 0x4854da0. Reuse the FDE decoder and owner
provenance from restart-owner-flow and the slot binding from
restart-loop-bindings. The latter started at individual argument loads.
Here trace from decimal offsets [387,809) and [2035,2230), including the
out-of-line first segments at +2472 and +2381. offline.log records every
visited instruction and its raw bytes, plus sample ordered events.

Interpret the four qwords starting at owner +0x2468 and +0x2258 as
capacity C, base B, head H and length L respectively. At +397 NEG and
+405 JNO exclude C = 2^63 in the first layout. For H <= C and L <= C,
the code subtracts C from H once if H equals C. Call the result S.
With D = C − S, the first segment visits min(D,L) slots starting at S,
then max(L − D,0) starting at zero. CMOVB and CMOVA use the flags of
L − D. The equality case keeps S + L as the end. L = 0 bypasses both.
The first loop holds its count in RBP and restores the owner from
RSP+112 before the second loop or backing release.

| Width | Count field VA for slot j | Nested size | First / second / backing call |
|---|---|---|---|
|48|B + 48j + 24|N|2539 / 631 / 668|
|40|B + 40j + 16|96N|2467 / 2191 / 2224|

Each visit v reads N. Nonzero N gives release r(pointer at field+8,
size mod 2^64), then nonzero C gives one final r(B,C times width).
All calls use slot 0x64df4a0 and zero third argument. Assume normal
returns, stable relocation, SysV preserved registers and private stack.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 (59807616e). Standalone MIT fixture, standard library only.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-ring-order
mkdir -p work
rustc --edition 2024 -O "$d/order.rs" -o work/order11359
work/order11359 >work/order11359.txt
python3 -B "$d/trace.py" <work/order11359.txt >work/trace11359
cmp work/trace11359 "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Independent Rust uses modular indexing. Compare every visit and call
against decoded target operations for C = 0..8, H and L = 0..C,
three populations (positive, alternating zero/maximal, empty payloads).
H = C is a boundary probe. Large counts test arithmetic only.
Each owner matched 1710/1710 traces. Ten one-bit changes per owner to
initial offsets, strides and backing scales caused wrong traces or
unmapped reads. No normalized bytes or compiled window claim.

## Results and limitations

No gate requested. This checks normal cleanup order on synthetic data.
It leaves malformed layouts, unwind behavior during calls and checkpoint
application open. Next compare the C = 2^63 iterator helpers at +708
and +794 across the two owners.
