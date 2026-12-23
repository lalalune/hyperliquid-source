# RE-002 #11364 · Negative-filter dispatch in L1Map visitors

Foundation, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and workspace revision 2c805381113feb492106d1a1f7125d14f4204835.

## Reproduce

From root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e). Reuse the saved post-ThinLTO objects from the sibling
l1map-visitor-frames build or regenerate them with the first command.
That locked offline release build uses the L1 map visitor harness Cargo.lock,
64 CGUs, v0 names, saved temporaries and unresolved linker symbols allowed.
Static reads only after building. No captured executable or harness run.

~~~sh
d=research/work-items/RE-002-i11364-build-variants
bash "$d/l1map-visitor-frames/build.sh"
p=$d/l1map-cleanup-dispatch
python3 "$p/dispatch.py" > work/i11364/dispatch.out
cmp work/i11364/dispatch.out "$p/dispatch.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: Two comparison passes on saved objects. Checks reject shifting the message by one byte, flipping the low displacement byte at every pad and corrupting the first byte of either helper. Base make doctor passed. Base make verify failed on src/node115-agent-erase-state/nonce.rs digest and make catalogue-check reported overlapping target windows.
- Proof of change: Previously 224 action-bearing sites had equal LSDA bytes but masked pad destinations. All 224 have filter -1 and one protected call each. All 224 distinct landing VAs begin with ff15 referencing 0x64df4c0, whose relative relocation binds 0x1680cab. Every corresponding object candidate requests core::panicking::panic_in_cleanup via GOTPCREL with addend -4.
- Runtime logs: [dispatch.log](dispatch.log) records raw helper bodies, CIE/FDE pairs and data followed by frame VA, site offset, length, action, protected call VA and hex, pad VA and hex. See the digest-pinned sibling frames.log for full visitor CIE/FDE/LSDA bytes and symbol alternatives.

## Implementation and comparison

The 20-byte helper loads the exact 36 bytes at 0x46e9bd into a pointer/length
pair and calls via 0x64e1f28. The destination 0x1680e40 matches all 30
bytes of panic_nounwind_nobacktrace outside relocations. For both helpers
exclude only the four-byte RIP data displacement (offset 7 or 15) and
final four-byte GOT displacement. Neither body matches raw. Resolve FDE
CIE references and starts by content and placement, retain CFA and range.
Both zR frames agree with no LSDA or type table. This confirms edges into
existing functions without adding function counts.

## Results and limitations

The second helper references 0x6407a38 and calls via 0x64e1f20 to 0x1680d00.
Its location data and the latter destination's identity remain open here.
No claim about actual exception execution, final placement, section equality
or additional registrations or gates. Next test the action-zero cleanup
paths for convergence on the imported resume routine.
