# RE-010 #3920 | Selector 3 validation and release

Component dex-registry. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base df4231c5bc08d510195c616ebae483a6415111bf.

## Evidence

Before this packet handler-tables identified destinations and miss-cleanup
covered absent membership. For a hit, target.log follows selector 3 in the
4040-byte FDEs at linked VAs 0x2c4d2f0, 0x55b8420 and 0x55b93f0.
Ranges are half open. At +0x619..0x662 the caller copies 32 bytes from
payload+8. Length above 10000 unsigned writes 0x158 and jumps to +0xe2d.
Within +0xb3b..0xbd6, the loop reads a dword at row+8 every 16 bytes.
The call at +0xb70 reaches respectively 0x2c4eed0, 0x55bb950 and
0x55bba20. These already catalogued 207-byte guards all use slot 0x64e5b38
to 0x46aac00, with table offsets 0x7c0, 0x7c0 and 0x1330, plus 0x90.
Non-0x1a2 propagates. Dword 1 at result+8 yields 0x174. Otherwise
the unsigned qword at +16 divided by 10000 must equal the saved RCX
or the guard yields 0x156. The replay proves the reciprocal rounding
bound over u64. Asset and DEX names are inferred.

The first failing guard takes +0xdd1..0xe53, producing outer byte 15
and freeing nonzero capacity times 16 through +0x1e6..0x1f3.
On exhaustion (including empty), +0xba7 passes the output directly to
0x2608d60, 0x5208530 or 0x5208370 respectively. The caller then releases
nonzero capacity via the same 0x64df4a0 allocator slot and clears ECX.
At +0xc67..0xc8e the table index is zero, so CL zero skips the second
release at +0xc81. This establishes caller cleanup on normal return.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33.
Run at root with assertions enabled. Standalone Rust, no Cargo resolution.

~~~sh
d=research/work-items/RE-007-i3916-dex-user-switch
p=$d/selector-three
python3 -B "$p/replay.py" >work/three3920
cmp "$p/target.log" work/three3920
rustc +1.95.0 --edition=2021 -O --test src/node115-dex-registry-user-switch/tests/batch16.rs -o work/i3920/test16
work/i3920/test16
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Implementation and comparison

The independent Rust projection in tests/batch16.rs accepts valid decoded
rows and callbacks. static115.py replays handler-tables exactly and checks
the linked FDEs. replay.py constructs synthetic resolver outputs, verifies
asset visitation order and compares visit count, rejection tag (zero
denotes forwarding in these fixtures), submission, release count and size.
Two optimized builds agree, 60/60 traces agree across the three projections,
48/48 operand corruptions rejected. See test.log for early exit control.

## Results and limitations

Static only. No captured execution, new compiled window, mask or gate.
Assumes coherent capacity and normal returns. Excludes error padding,
inactive payloads, allocator internals, submission effects and unwind.
Next follow the 56-byte loop and AL gate for selector 5.
