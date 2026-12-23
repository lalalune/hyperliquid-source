# RE-002 #11364 · Where do L1Map cleanup paths resume?

Foundation, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static observations at f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c using the
saved l1map-visitor-frames build (source 7f21f18d2f99514a8d8d5c84635931ecb883bada).

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7 and GNU readelf 2.42.
To recreate objects use the sibling locked offline harness build with
rustc 1.95.0, ThinLTO, 64 CGUs and the exact flags in build.sh.
No captured or linked program execution. One build reused for two passes.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
a=$p/l1map-resume-paths
python3 -B "$a/resume.py" > work/i11364/resume.out
cmp "$a/resume.log" work/i11364/resume.out
(cd "$a" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Both passes agree. Each resume displacement fails the PLT check after a one-bit mutation. Every successor must be a decoded instruction in the same FDE and every exit must have the matching object relocation.
- Proof of change: The earlier dispatch packet left action-zero destinations open. All 498 nonzero-pad action-zero rows across 204 visitor frames now map from 480 distinct pads to 336 distinct resume calls. 367 rows reach one resume call and 131 reach two.
- Runtime logs: [resume.log](resume.log) lists ELF VA, decimal LSDA start and length relative to entry, pad VA, branch offsets with instruction bytes and relative destinations in hex, then absolute exit VAs with bytes. The digest-checked sibling frames.log supplies raw CIE/FDE/LSDA, symbols and bounds.

## Implementation and comparison

Reuse the sibling whole-body comparisons outside four-byte relocation
operands. Resolve every reachable resume E8 operand independently against
PLT32 _Unwind_Resume with addend -4 in every candidate. The PLT stub at
0x63f0a50 jumps via 0x64ee178 with JUMP_SLOT _Unwind_Resume@GCC_3.0.
For example the pad at 0x2789700 includes a backward jump at 0x2789727
to 0x2789710. The branch at 0x2789730 skips the indirect call at
0x2789740 on the route to 0x2789762. Fallthrough reaches 0x2789749.

## Results and limitations

Static reachability follows both conditional edges and assumes normal
return from other calls. Revisited blocks are processed once per row.
43 distinct backward edges preclude assuming straight-line cleanup.
No claim of termination, branch feasibility, nested exception behavior,
linked section equality, new window registration or gate. Next compare
the direct drop callees and distinguish aliases by actual destination.
