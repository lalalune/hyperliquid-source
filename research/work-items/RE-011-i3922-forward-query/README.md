# RE-011 #3922 · The query serializer in the EVM RPC forwarder

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet compares one complete dependency FDE at 0x17094b0..0x17095db
against `form_urlencoded::Serializer<url::UrlQuery>::append_pair`. It
accounts for 299 bytes of the evm-rpc call graph.

The existing `node115-p02-url-append-pair-17094b0` registration covers
the same FDE. [witness.json](witness.json) retains this independent
comparison with the forwarder call sites and control build. It adds
no registry bytes.

## Evidence from the caller

The forwarding poll at 0x17480e0 contains the following links, all checked
by [verify.py](verify.py) against the pinned image.

| Call | Destination | Role |
| --- | --- | --- |
| 0x17491da | GOT 0x64e2280 to 0x5d02040 | Open a mutable URL query |
| 0x17491f6 | 0x17094b0 | Append one key/value pair |
| 0x1749247 | 0x5d02200 | Restore an existing URL fragment |
| 0x174b8c9 | 0x174ed40 | Drop the serializer during unwind |

The loop takes the key from a 16-byte slot and the owned value from a
24-byte slot. At 0x17491e6..0x17491f6 it passes two pointer/length pairs
after the serializer. The callee conditionally inserts an ampersand, calls
the same encoder twice around the equals sign, and returns its receiver.
This identifies the query operation available to the shared HTTP code.
It does not establish that this RPC invocation actually supplies query
parameters. The [drop comparison](../RE-011-i3922-evm-rpc-url-query-drop/README.md)
independently establishes its cleanup.

The [earlier dependency probe](../RE-002-node115-dep-vendored-crates-form-urlencoded-proof/README.md)
used a modeled string-backed target. This build keeps the actual
`url::UrlQuery`, including its private URL and fragment state, and takes
the method address directly. The compiler emits the same 299-byte
unplaced section as the earlier probe. The second FDE from that packet
is outside this task.

## Compiler evidence

[unit.py](unit.py) reads the original url 2.5.4 and form_urlencoded 1.2.1
archives by SHA-256 from the local Cargo cache. It makes form_urlencoded
a module of url in a scratch directory and qualifies one parser import.
The implementations and source line numbers are unchanged. A second
configuration keeps both as separate crates. Their published licenses
apply to the original sources. The probe and checker are MIT. This build
arrangement tests how the optimizer sees the two implementations. It does
not identify the historical Cargo graph or rule out other versions.

Rust 1.95.0, edition 2018, opt-level 3, overflow checks, one codegen unit,
LTO off. The checker reads the exact ET_REL function and its nine four-byte
RELA fields. [compiler.json](compiler.json) retains the full source bytes,
linked operands, compiler section, symbols, control and FDE. The unplaced
object is [object.bin](object.bin). [records.json](records.json) records
every original difference and all nine resolved references, with no
instruction rewrites or extra masks.

The raw comparison is 267/299. All 263 bytes outside the 36 relocation
bytes agree. FDE sizes and CFI match, with no LSDA. Both links point to
the 41-byte finished-serializer literal. The two panic descriptors retain
the form source at line 361, column 10 and URL source at line 3168, column
32. File names differ in the joint build. The encoder spans 534 bytes in
this build and 528 at 0x1770ca0. Reserve spans 111 bytes on both sides.
Neither helper is claimed. No complete forwarder, whole-ELF match, RPC
network activity or execution of a captured program is implied.

## Replay

From the repository root, Python 3.12 suffices for the first three
checks. Compiler replay uses Linux x86-64 with pyelftools 0.32 and cached
crates from [Cargo.lock](harness/Cargo.lock). Each output directory must
be fresh. Both probes are compile-only.

```sh
d=research/work-items/RE-011-i3922-forward-query
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/verify.py" --self-test
PYTHONPATH=tests python3 -B -m unittest -v test_evm_rpc_i3922_forward_query_115
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_TERM_COLOR=never
bash "$d/build.sh" work/query-1
bash "$d/build.sh" work/query-2
python3 -B "$d/verify.py" --builds work/query-1 work/query-2 --self-test
```

The last command compares the two compiles and the checked-in capture.
It uses the [same object and FDE readers](../RE-011-i3922-rpc-forwarder-and-limiter/verify.py)
as the adjacent response probes. Full link hashes can vary by linker or
build path. `--write` regenerates the capture in a scratch checkout.

The existing `node115-p02-url-append-pair-17094b0` registration covers
the same FDE. [witness.json](witness.json) retains this independent
comparison with the forwarder call sites and control build. It adds
no registry bytes.

## Evidence

Change types: non-ui

Proof of change: At `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07` the
candidate lacked a registered object from the actual URL implementation.
The joint build produces 299 bytes, the separate-crate control 118. The
checker also rejects an altered separator, a redirected masked call, a
short body, a wrong URL source coordinate and a missing reserve field.

Runtime logs: [Offline compiler, controls and comparison](offline.log).
Warnings concern cfg names, a nested crate attribute and an upstream
wide-pointer comparison. The identical two-build results include the
compiler object, retained link and separate-crate control.

Test results: On the base above with this packet and the response probe,
both clean offline Linux builds and the static comparison passed. The
[focused tests](../../../tests/test_evm_rpc_i3922_forward_query_115.py)
cover the manifest, direct caller and helper bounds. Project-wide
verification separately reported a pre-existing digest discrepancy for
`tools/gossip_response_record.py` on that base.
