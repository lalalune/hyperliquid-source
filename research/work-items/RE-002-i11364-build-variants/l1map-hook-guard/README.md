# RE-002 #11364 · Which hook calls release the panic read guard on unwind?

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6827782ea5ccf9dc693bab95e7655975a4873a4a. Static ELF VAs.

## Reproduce

Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0 (59807616e).
From the root, reuse the previous locked offline ThinLTO objects or
build once with the sibling harness on line two. No target execution.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-hook-guard
python3 -B "$b/guard.py" >work/i11364/guard
cmp "$b/guard.log" work/i11364/guard
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: The prior handler ended at the two calls through 0x64ec640. Bulk row 5c9b316 already compares the frame. This joins all 17 hook calls to LSDA intervals by return PC minus one and verifies both guard calls, shared lock, TLS operand agreement and three diagnostic records.
- Runtime logs: [Offline comparison](guard.log) includes object digests, target and compiler bytes, instruction VAs, field offsets, kinds, addends and resolved operands. For kind 9 an unresolved import retains the slot VA. Kind 23 records signed TLS displacement and inferred symbol displacement after removing the addend.
- Test results: Repeat comparison passed for 14 full Rust bodies, 14 header entries and CIE/FDE pairs, three exception tables and 150 diagnostic bytes. Of 1,940 code bytes, 1,616 compare unchanged outside 81 four-byte relocation fields. Each fixed byte and each compared LSDA byte rejects a low-bit flip. Short code and one-byte diagnostic shifts fail.

## Interpretation and limits

At 0x5c9b316 the count helper returns 2 on the hook path. It checks
FS[-1112] and advances FS[-1120]. The hook clears the former on normal
release. Both reads of payload slot +40, default_hook and the custom
callback through its own slot +40 end inside [109,204). They select
+454, saving RAX in RBX. The guard drop at +457 resolves to 0x5c74110
just like +204. Both references inside that helper resolve to 0x64fffc8,
the same lock as the hook. The atomic decrement wakes via 0x5c847a0
when the result with bit 30 cleared equals 0x80000000 (NEG overflow).

Only [457,462) selects +470 with filter -1, calling panic_in_cleanup.
Otherwise the pad restores the exception to RDI and calls 0x63f0a50.
The normal guard call has explicit zero landing and the count call
has no covering row. These are distinct table observations.

Names follow Rust objects, with possible aliases. Address fields in
unwind records compare by referent. No independent TLS layout, custom
runtime hook, recursive callee closure or whole-section proof. No new
text registration or gate requested. Next trace the captured writer
cleanup in default_hook at 0x5c9b059.
