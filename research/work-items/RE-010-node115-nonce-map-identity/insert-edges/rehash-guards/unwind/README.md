# RE-010 #3914 — nonce reserve exception dispatch

Linux x86-64 l1-shared, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 33d4aa22239869b8cff0836abeb1977c0fb367ce. Static ELF VA
observations and cleanup inference. Only this evidence directory changes.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
(59807616e). Same nonce_lookup probe and Cargo.lock as the parent
comparison. lookup-find/replay.py supplies the offline ThinLTO build
with overflow checks, four codegen units, vendor path remaps and
emitted relocations. No captured execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/unwind
    python3 -B "$d/unwind.py" >work/nonce-unwind.log && diff -u "$d/offline.log" work/nonce-unwind.log

## Evidence

Change types: non-ui
Test results: edges.pair with inspect on both work/l1dec25 probe builds produced identical reports. Decoded 12 intervals and classified 22 calls on each side. Rejected all 152 individual low-bit changes to the two 76-byte exception records.
Proof of change: The resize packet identified the second guard drop but left its protected intervals open. Follow nonce insertion slot 0x64e6290 into reserve_rehash. FDE 0x1271100 for [0x3ee0ed0,0x3ee1671) points to 0x30fc54. Probe FDE 0x18050 for [0x2f160,0x2f902) points to 0x21114.
Runtime logs: offline.log records full body hashes, exception bytes, half-open ranges, all call bytes and dispositions, both landing pads, helper data and dynamic imports.

## Implementation and comparison

Both language-specific data areas omit LPStart and use 67 bytes of
ULEB128 call-site records. The comparison uses instruction boundaries
and call membership, keeping gaps distinct from encoded zero pads.
The two tables differ in order and boundaries. In particular the
count underflow call at 0x3ee14be is earlier than the transfer panic
calls, while probe 0x2f8ca follows them. Both select the same guard
role as the four transfer calls. Target ranges [0x3ee14b7,0x3ee14c4)
and [0x3ee15cc,0x3ee160e) select 0x3ee1641. This passes rsp+24 to
prepare_resize disposal at 0x3ddd030. Five other calls select
0x3ee1656 and rehash_in_place disposal at 0x3ddcee0. The two pads
save rax in rbx and converge at 0x3ee1663. The PLT jumps in each
image resolve through JUMP_SLOT and dynamic symbol names to
_Unwind_Resume.

Nine calls have explicit zero pads. Both guard drops during unwind
have action 1 and distinct pads calling the same panic_in_cleanup
helper per image. The first such panic call lies outside all encoded
intervals on both sides. The second has an explicit zero pad.
The 20-byte helper at 0x1680cab agrees with probe 0x286eb on 12 raw
bytes. Differences occupy the two disp32 fields. Both address the
same 36 message bytes and call through distinct slots. No masks.

## Results and limitations

The 1954/1953-byte reserve pair remains unequal. No claim about
personality execution, runtime unwinding, every call destination or
whole-component identity. Existing dependency entries include
node115-w20-vendored-deps-3ee0ed0 and node115-std-1680cab.
No registration or gate change. Next compare the unprotected
allocation failure return and error call at 0x3ee14e1 with 0x2f83e.
