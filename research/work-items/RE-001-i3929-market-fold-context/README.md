# RE-001 #3929 · Market iterator with a wider context

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange / rust-alloc. Register only the complete 498-byte Vec iterator
function at 0x58686c0..0x58688b2.

The [key harness](../RE-010-node115-asset-key-try-fold/keys.rs) includes
two table layouts. Use its error and market models and substitute the
system allocator. Build the [perpetual market probe](../RE-001-node115-perp-asset-fold/probe.rs)
twice with rustc +1.95.0 targeting x86_64-unknown-linux-gnu, ThinLTO,
16 codegen units and overflow checks. Only the middle array length
changes in the code. Neither binary is run.

With 221 words the previously registered step at 0x2706300 matches.
With 587 words the second table moves from +0x7c0 to +0x1330. The
first stays at +0x90. This accounts for the two fixed byte differences
at 52 and 53. The resolver slot 0x64e5b38 leads to 0x46aac00. Bind
the residual drop at 0x5951270 and unwind call at 0x63f0a50 separately.

Both calls in 0x5b302c0 test the low bit of al. The first at 0x5b302f8
branches to 0x5b303e2 on a clear bit. The next at 0x5b303ab branches
to 0x5b30413. Both take rdx into rbx on the set-bit path. The iterator
advances by four and returns 2 on exhaustion. These checks establish
local layout and control flow only. Original field types remain open.

489 raw bytes and all 486 stable bytes match. A mutation at each
byte must fail either comparison or destination resolution.

From the repository root with Capstone and the pinned index

    a=research/work-items/RE-001-i3929-market-fold-context
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_market_fold_context_115
    python3 tools/byte_window_overlaps.py

Initial generation used verify.py --emit followed by make catalogue.
