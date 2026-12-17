# RE-012 #3927 · From process entry to the first CLI resume

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Component `node-runtime`.
Static offline comparison only. All changes are confined to this packet.

## Evidence

- Change types: non-ui
- Test results: Run from the root on Linux AMD64 with the authenticated ELF and work/ present. Commands below replay the comparison and three negative controls.
- Proof of change: [Independent Rust](entry.rs) reproduces the missing 63-byte node entry wrapper and rustc emits the missing 5-byte short backtrace callback. [Verifier](verify.py) checks their consumers and the compiler descriptor across the foundation boundary.
- Runtime logs: [Offline stdout](offline.txt) includes complete placed code and descriptor bytes, relocation offsets, types, destinations and rejected mutations. No captured code ran.

```sh
make doctor
make verify
d=research/work-items/RE-012-node115-whole-node-runtime-proof
python3 -B "$d/verify.py" --scope > work/entry-review
diff -u "$d/offline.txt" work/entry-review
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Omit `--scope` for the stable binary comparison after catalogue changes.
The verifier runs `rustc +1.95.0 -O --emit=obj -o <temporary>/entry.o <packet>/entry.rs`.
No external Rust dependencies. The dispatcher stand-in escapes the frame to
keep the call boundary and is excluded from comparison. An earlier aggregate
with opaque prefix and suffix fields generated a memset and different prologue.
The byte array with a single initialized element avoids that extra operation.

## Observations and candidate placements

The [entry map](../RE-001-node115-entry-start/README.md),
[callback trace](../RE-017-entry-checkpoint-115/README.md) and
[CLI dispatch](../RE-012-node115-cli-execution-dispatch/README.md) give
independent context. Here the entire five compiler sections are compared
to decoded, return-terminated .eh_frame ranges. No bytes are masked.
Only the 5-byte section is directly equal without relocation. Four sections
(128 bytes) match after six signed 32-bit fixups using S + A - P with
A = -4 and the GOT slot as S for GOTPCREL. The separate 48-byte data
comparison applies three absolute object relocations and three target
RELATIVE addends at zero load bias.

| VA | Bytes | Coordinator disposition |
| --- | ---: | --- |
| 0x2cd8370 | 63 | New node-runtime candidate, PLT32 +0x33 to 0x2ae1690 |
| 0x2c7bb70 | 5 | New rust-std dependency candidate, no fixups |
| 0x2cef8f0 | 39 | Existing foundation C main, reuse |
| 0x292e230 | 13 | Existing foundation body, FnOnce vtable shim role |
| 0x292c5c0 | 13 | Existing foundation body, shared lang_start closure role |

The ELF entry supplies C main to the imported libc start routine. C main
passes the stack word containing 0x2cd8370 and descriptor 0x6440b48 through
GOT 0x64e6c30 to 0x5c99970. The compiler's vtable relocations differentiate
the otherwise identical callback shapes. In particular the catalogue labels
0x292e230 as a closure, but the +0x18 slot binds the FnOnce shim in this
build. The runtime call at 0x5c99e21 selects +0x28, shared with +0x20.
Both shims dereference their argument and call the short backtrace wrapper.

The node wrapper reserves 0x2c48, writes zero at rsp+0x222 and passes
rsp+8. The selected dispatcher CFG path reloads the incoming pointer from
rsp+0x18 for four 0x2c40-byte memcpy calls. The fourth destination at
rsp+0x5aa8 travels in r12 to the poll at 0x2ae41e0. Its byte read at
+0x21a agrees with 0x222 minus 8. Entry zero in the signed table at
0x6040e4 selects 0x2ae420b. The verifier flips one bit separately in the
actual wrapper's call displacement, its tag immediate and the resolved
shared method pointer. All fail the same exact comparison used for success.

## Scope and limits

The historical map's 858 extents reconcile to 477 implementation windows,
42 dependencies, 12 other-component windows, two listener mismatches
(0x2a64130 and 0x2b905a0) and 325 absent starts on this base. These are
lookup results only. Process entry independently requires 0x2cd8370 even
though it is absent from the map. Conversely, bracketed residuals have
no automatic ownership. No denominator or gate change follows.

The frame is a layout representative. Method names are compiler-supported
inferences. CFG traversal assumes normal returns, ABI preservation and the
selected branch outcomes, abstracts the stack probe loop and does not prove
path feasibility or runtime state. The 4,386-byte dispatcher and 11,142-byte
poll remain unregistered. Their full behavior, exception paths, remaining
gossip and stream callees, dynamic imports and whole-ELF layout remain open.
