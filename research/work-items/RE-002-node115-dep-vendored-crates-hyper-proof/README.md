# RE-002 #3929 · Vendored Hyper on Linux x86-64 node #115

Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is the native bind failure boundary and a separate HTTP/1 source discriminator.

## Observations

The ELF reproduces RE-002-build-provenance's 149 vendor prefixes starting
at 0x4319b4 and RE-002-node115-vendor-inventory's exact set of 20 files.
Neither pins a version. All four pointers below use R_X86_64_RELATIVE
and the full code_Mainnet/z_vendor/hyper path. The separate z_forks/hyper-fork
tree supplies none of these four records.

The 801-byte FDE at 0x2ae1360 dispatches state byte zero through the signed
table at 0x60408c to 0x2ae1388. It saves the pointer to the field at +0xa0
in stack slot +0x1b8. After 0x2e70d80, a 32-bit tag 1 sends the payload at
rsp+8 through 0x2e738b0. Otherwise the 32-bit value at rsp+4 enters
0x2e6b8b0. A 64-bit tag 2 there supplies rsp+8 directly. Both error edges
pass the saved address slot by reference and the error in RSI to 0x2e75c10.
The success edge continues at 0x2ae13ca.

Inside 0x2e6b8b0 the ioctl import receives request 0x5421 and a pointer to
1. Failure reads errno, calls 0x2e738b0, stores tag 2 and calls close.
Success passes tcp.rs 131:24 into the call through 0x64e89e0. Its tag-2
path also calls 0x2e738b0. The final panic closure uses server.rs 81:13
and a 24-byte format record. The log resolves all eight displacement
destinations of the registered 103-byte closure, including its cleanup
calls. No byte masks were applied. Static GOT bindings leave runtime
import addresses open.

## Source inference and limits

Using the catalogue labels each_addr, Error::new_listen, AddrIncoming::from_std,
Server::bind closure and panic_fmt, this matches the two-stage listener
setup in Hyper 0.14.29 server/tcp.rs lines 120–132 and server/server.rs
79–83. The caller's higher-level owner and private configuration remain
unknown. The address formatter at 0x2e74700 has only a masked twin label.
The precise helper semantics, cleanup equivalence and remaining dispatch
states are open.

The catalogue compares from_std with 0.14.32, the closure with 0.14.29
and WriteBuf at 0x2e415a0 with 0.14.16. In that last FDE, subtraction
borrow and addition carry lead to separate io.rs locations at 524:9
and 632:9. The corresponding expressions are cursor length minus position
and header plus queue remaining. The archive line tuples in log order
(server panic, TCP conversion, subtraction, addition) are

| MIT Hyper reference | Lines |
|---|---|
| 0.14.16 | 87, 39, 518, 626 |
| 0.14.29 | 81, 131, 524, 632 |
| 0.14.32 | 81, 131, 536, 644 |

Only 0.14.29 agrees across this sample. The HTTP/1 comparison demonstrates
why a registered template label cannot pin the native build. Other releases,
local edits, mixed builds, actual Cargo graph, features and LTO remain open.
The independent Rust model uses a boxed displayable cause as a stand-in.
Its PC32 format reference resolves to identical bytes and its panic call
names panic_fmt. Its frame and inlined destruction differ (207 versus 103
bytes). No implementation window or gate credit requested.

## Evidence

Change types: non-ui

Test results: Run from repository root with Python 3.11+, pyelftools 0.32,
Capstone 5.0.7 and rustc 1.95.0. The verifier parses four actual .eh_frame
records, decodes their entire ranges and checks selected CFG edges. It
redirects one JE to the other valid error block in memory and requires
rejection. Only the independent model is compiled. No node execution.

Proof of change: The core replay is offline. Archive comparison additionally
uses the three public .crate files verified against the corresponding
RE-002-i3929-h2-hyper-vendor-wave2 harness Cargo.lock checksums.

Runtime logs: [offline.log](offline.log) includes the negative result and
the three source comparisons. Use these commands for full replay.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-hyper-proof
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
# Only if the pinned archives are absent
for v in 16 29 32; do
  curl -fsSL "https://static.crates.io/crates/hyper/hyper-0.14.$v.crate" -o "work/$v.crate"
done
python3 "$p/verify.py" --archives work >work/hyper-check.log
diff -u "$p/offline.log" work/hyper-check.log
```
