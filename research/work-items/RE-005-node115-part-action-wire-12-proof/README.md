# RE-005 #3912 · Borrowed scalar Display callbacks in action-wire

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Independent MIT Rust in
`src/action-wire/tests/error_scalar_display.rs`. The log pins its source hash.

## Evidence

Change types: non-ui

Proof of change: The earlier [argument probes](../RE-005-node115-action-error-arguments/README.md)
record writer output. This comparison recovers compiler output for three complete
callback bodies referenced by action error Display 0x46ef710. None of these
starts appeared in research/byte-windows.json on the base. Candidates for coordinator review:

| Rust probe | Half-open #115 FDE | LEAs in caller | Raw equal | Placed equal |
|---|---|---:|---:|---:|
| nonce | 0x44dbf30..0x44dbf66 | 3 | 44/54 | 54/54 |
| amount | 0x44dbe80..0x44dbeb6 | 10 | 44/54 | 54/54 |
| index | 0x46dd5e0..0x46dd616 | 3 | 42/54 | 54/54 |

Observed from .eh_frame using work/index/node-115-fde.tsv coordinates and
the CIE's signed PC-relative encoding. Each single block loads the borrowed
pointer, builds a stack pair with a GOT-loaded callback, loads two writer
words, references c0 00 and calls via 0x64df6f0 (RELATIVE to 0x1680500)
before restoring the stack and returning. The log lists all 16 LEAs, the
three callback bindings, disassembly and complete byte strings.

Inference from the existing argument map and writer results gives u64 for
nonce tags 203–205, f64 for amounts such as tag 108, and u32 for the
second field of tag 201. The wrappers alone cannot distinguish those types.
The verifier checks rustc's demangled symbols, the two template bytes and
ELF RELATIVE addends. It applies GOTPCREL at +15 and +45 and PC32 at +34
using slot or literal VA plus addend minus relocation VA. No masked bytes.
Placement uses observed target addresses. The second u64 slot at 0x64df6c8
resolves to the same function but fails byte comparison in place of 0x64e0a98.
Six one-bit body mutations and three redirected GOT entries are rejected.

Test results: On Boat Linux AMD64, make doctor and make verify passed on
the base. Nine focused tests passed. The new integration test compares each
borrowed writer with action_wire::error_display::Argument::scalar at five
boundaries including signed zero and integer maxima, then truncates each
record by one byte. Truncation rejection is reader policy. The existing
errors test also checks captured offline model output. The writer unit uses
core/std only. Cargo uses the crate's real locked path dependencies.

Runtime logs: [offline.log](offline.log) and [rust.log](rust.log). Replay at root:

```sh
p=research/work-items/RE-005-node115-part-action-wire-12-proof
python3 "$p/verify.py" >work/action12-replay.log
diff -u "$p/offline.log" work/action12-replay.log
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/action-wire/Cargo.toml --test errors --test error_scalar_display
rustfmt +1.95.0 --check src/action-wire/tests/error_scalar_display.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Limits: exploratory opt-level 3 moved writer loads earlier. Direct
Formatter::write_str probes for cancel and congestion emitted indirect
helper jumps instead of the observed inline vtable loads at 0x41c6930 and
0x46dd780. Neither is counted. The probes reconstruct the callback ABI
in a test unit. Production rendering remains unchanged. No helper body,
caller identity, original source type, entire module, signing path or
node equivalence is claimed. Static only. No registry or gate changes.
