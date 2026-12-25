# RE-002 #11364 · How does writer selection change default hook cleanup?

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 35a7f1e2c48e9518a809572e1e67afb4d97a32dd. Static ELF VAs.
No target execution.

## Reproduce

Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e). From
the repository root reuse the sibling saved objects or build once
on line two with the locked offline release ThinLTO harness.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-hook-writers
python3 -B "$b/writers.py" >work/i11364/writers
cmp "$b/writers.log" work/i11364/writers
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Extends the prior default_hook body comparison through both writer tables, 15 absolute slots, both write_fmt implementations, the common closure and nested guard releases.
- Runtime logs: [Offline comparison](writers.log) preserves compiler and target bytes, field offsets, kinds, addends, resolved operands, header entries and call rows by return PC minus one. Includes the excluded body.
- Test results: Repeated comparison agrees for 29 complete Rust bodies, their CIE/FDE pairs, 29 header lookups and seven LSDAs. 4,421 of 5,023 code bytes compare unchanged outside 149 four-byte operands and six additional TLS instruction bytes. Reject short bodies, low-bit changes in each fixed byte and LSDA byte, shifted tables and malformed TLS rewrites.

## Observations and inference

At 0x5c9b059, after try_set_output_capture, null RDX or an odd
AL selects stderr at 0x64c3888. Otherwise the hook locks at RDX+16
and passes the vector at +24 with table 0x64c38d8. Both tables
match 80 file bytes apiece before relocation. Both calls target
0x5c8116c. The first ends at +141 outside [200,216). The second
ends exactly at +216, placing its last byte inside. Only the latter
selects +316. There the guard drops at 0x5c740a0, then an atomic
decrement on the saved allocation calls 0x5c98a80 on zero before
resume. The normal path instead reinstalls capture after guard drop.

Inside 0x5c8116c all three indirect calls via writer offset 72
select +329, releasing the backtrace lock via 0x5c74d60 before
resume. The two possible write_fmt functions at 0x5cad560 and
0x5caca20 differ in adapter reference at field 36. All remaining
field destinations agree. Both route fmt::write and panic_fmt
through +116 on unwind. Error drop at +129 selects +142 with
filter -1 and calls panic_in_cleanup. Normal drop at +100 has no pad.

PC-relative resolution includes trailing immediate bytes for addend
-5. Kind 9 retains slot VA for unresolved imports. Kind 23 subtracts
the addend from the signed TLS displacement. Kind 22 checks the
GOTTPOFF rewrite to immediate MOV for CURRENT and ID. Position-dependent
unwind fields compare by referent.

## Limits

get_backtrace_style at 0x5c9af30 has matching unwind metadata but
one fixed byte differs at +91 in this build. The stack address goes
to RSI in the object and RDX in the target before the call to
0x5c81950. Excluded from totals. The separate registered ThinLTO
build remains independent. Next compare the caller and callee ABI
together across builds. Runtime selection, adapter internals, full TLS
layout and whole-section equivalence remain open. Existing bulk and
vaults-relro records cover the main anchors. No new registration or gate.
