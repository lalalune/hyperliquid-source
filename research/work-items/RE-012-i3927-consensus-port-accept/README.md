# RE-012 #3927 · Consensus listener accept loop at 0x2cc02d0

Component node-runtime. Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `e992f99cc2eb9860aee38629ffe98e6a337a196e`. ELF virtual
addresses, ends exclusive. No captured code runs and no listener opens.

## Result

| Complete FDE | Object equal | Outside fields | Placed | Unwind |
| --- | ---: | ---: | ---: | --- |
| 0x2cc02d0 to 0x2cc111b | 3,264/3,659 | 3,264/3,264 | 3,659/3,659 | CIE, personality, CFA program and LSDA equal |

The [earlier incoming study](../RE-012-node115-incoming/README.md) identifies
the accept4 and WouldBlock paths. The [other accept poll](../RE-012-i3912-node-port-accept/README.md)
matches 0x2afae20. Its flag model rebuilt here without forced outlining
gave 3,660 bytes and read the wrong state at +0xc9. The [consensus
builder](../RE-012-consensus-connection-builder-115/README.md) identifies
a listener and a string pointer and length in the second poll's caller.
The comparison checks all nine direct calls in the FDE starting at
0x2cde180, three arms at each of three rotations.

The second poll dispatches on +0xe8 through 0x60bc80. At 0x2cc030b
it reads the listener and copies the three words into +0x18 through
+0x2f. On retry it reloads the listener from +0x18. On success it copies
0xb8 bytes from +0x30. Seven PC-relative tables select six nested states
and the error representation. The IP-family branch constructs the
nine-byte message at 0x60f89e. The first-party Location cells are
0x644e518 (node/src/node_port.rs 45:117) and 0x644f560
(net_utils/src/tcp/tcp_listener.rs 17:67).

## Source and compiler decisions

[harness](harness/) adapts the MIT #3912 harness and its locked dependencies.
The label is modeled as a static string slice. Its use after failure is opaque.
Two synthetic roots retain the delay and accept polls. A separate root for
`anyhow::Error::msg` preserves its string argument. The original lifetime,
logging and exact call graph are unknown.

With the listener and label, 16 codegen units gave 3,660 bytes with the
right field offsets but different cooperative budget handling. One unit
gave 3,545 bytes. Keeping PollEvented::drop out of line and inlining
Box::drop gave 3,643. The missing string arguments and changed alignment
accounted for the remaining 16 bytes. With the error constructor root this
build matches. The two LLVM attribute choices are explicit in
[verify.py](verify.py) and [records.json](records.json). They reproduce
local codegen decisions. The original flags and unit partition remain open.

## Placement and controls

[body.bin](body.bin) is the unlinked symbol. The compiler supplies 27
PC32, 19 PLT32, 51 GOTPCREL and one GOTTPOFF relocation. Only these four-byte
fields and the three-byte TLS opcode relaxation are excluded in the
unplaced comparison. [bindings.json](bindings.json) records the observed
base addresses, GOT destinations and imports. Placement uses S + A − P,
including the seven addends relative to one table base. At field +1520
the linker relaxation replaces the R14 IE load with an immediate LE load
of −0x1130. No masks remain in [placed.bin](placed.bin). This is placement
using #115 observations, not an independently linked executable.

The checker uses the sibling's ET_REL, referent, unwind and mutation
checks. It verifies signed dispatch offsets, data, imports, Location
coordinates and complete placed bytes. [offline.log](offline.log) identifies
each differing helper and the two external bindings. Of 35 non-import
callee or function references, 25 match outside their own fields. Only
the accept poll is claimed. The 97 changed non-TLS bindings and 59
fixed-byte, callee and jump-table controls are rejected. The caller's
select behavior and data ownership outside this FDE remain open. No gate
changes. Next resolve the PollEvented destructor's separate codegen.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10, Capstone
5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2) and the locked crates cached.
The build uses Cargo release ThinLTO with overflow checks, one final-crate
codegen unit, save-temps and the two recorded LLVM attributes. Both builds
must use fresh output directories. A first IR pass identifies the two concrete
destructors by their drop-in-place callers. Cargo changes some Rust symbol
hashes with the checkout path. The rebuild saves its full records under
the build directory. Comparison permits a one-to-one renaming of legacy
Rust hash suffixes only. Symbol stems, attributes, helper bytes, field
records, unwind, bindings and both binary files must still agree. The log
omits these suffixes from its helper names.

```sh
p=research/work-items/RE-012-i3927-consensus-port-accept
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
python3 -B "$p/verify.py" --build work/consensus-accept-a | diff -u "$p/offline.log" -
python3 -B "$p/verify.py" --build work/consensus-accept-b | diff -u "$p/offline.log" -
python3 -B tools/run_tests.py --only test_consensus_port_accept_115.py
```
