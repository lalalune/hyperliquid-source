# RE-002 #11364 · Which fmt adapter replaces the error during unwind?

Foundation, Linux x86-64 node #115, ELF VAs.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 89df23d4ac8895ac5c4833c5959f2e13c7e24b18. Offline static only.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e).
From root use the locked offline ThinLTO objects saved by the first
command. The comparison reads the std and core objects without linking.

~~~sh
d=research/work-items/RE-002-i11364-build-variants
bash "$d/l1map-visitor-frames/build.sh"
b=$d/l1map-fmt-adapters
python3 -B "$b/adapters.py" >work/i11364/ad1
cmp work/i11364/ad1 "$b/adapters.log"
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Extends l1map-hook-writers field 36 through both adapter tables, their eight absolute relocations and the actual fmt dispatch to the error replacement pad.
- Runtime logs: [Static replay](adapters.log) includes both builds' code and raw unwind records, object hashes, relocation operands, sites, filters and header lookups.
- Test results: Repeat replay agrees on ten full FDE bodies, one raw and nine relocation-only, 1375 fixed bytes of 1519, three matching LSDAs. Truncation and low-bit changes at each fixed byte and LSDA byte fail. Shifted tables fail. Swapping the tables preserves raw bytes and changes all three method destinations.

## Observations and inference

0x5cad560 and 0x5caca20 feed RSI from 0x64c2ec0 and 0x64c2e30.
Both 48-byte file images describe size 16 and alignment 8. The shared
drop entry 0x5c742f0 reaches the same Error drop as the writers.
Its folded object name alone cannot identify a concrete Cursor type.
At 0x1680500 the unrelocated fmt body saves slot 24 at +52 for calls
at +117 and +196. The short path loads it at +398 and jumps at +425.
Neither fmt nor the vector method 0x5ca5b30 has an LSDA.

In stderr 0x5ca5c70 the retry drop at +133 has no pad. The prior
error drop at +172 ends exactly at +177. Its final byte falls in
[169,177), selecting +219. Both +177 and +219 store R12 to [R14]
(the adapter's +8 field). The latter moves RAX to RDI for resume.
On propagation through fmt both outer calls at +44 select +116,
where a nonzero saved error triggers drop before resume.

Only four-byte object relocations are masked. Kind 9 retains the
slot for dynamic imports. CIE links, initial PCs, personality and
LSDA pointers compare by referent. No dynamic execution, full data
closure, new registry credit or gate. Next resolve the vector
reserve edge shared by slots 24 and 32.
