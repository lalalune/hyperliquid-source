# RE-011 · #3922 · The oversized log response constructor

EVM RPC on Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which error constructor does `eth_getLogs` use when the next matching
log exceeds the remaining response budget? The earlier
[scan replay](../RE-011-i3922-get-logs-scan) observed this failure.
This packet identifies the constructor and compares its complete code,
error-code table and unwind information.

## Observations

The handler table at `0x64458a0` points to `0x2a2cb70` at offset 24.
Its call at `0x2a2e341` uses GOT slot `0x64e21c8` for the per-block
collector `0x16bffa0..0x16c0596`. Budget subtraction at `0x16c01b0`
branches on borrow to `0x16c0449`. The collector uses these constants.

| Address | Use |
| --- | --- |
| `0x4595c8` | Limit 1,048,576 |
| `0x448d8a` | Formatting template for “Exceeded max limit of ” followed by the limit |
| `0x47c3cd` | 19-byte message “Response is too big” |

It sets code −32008 at `0x16c048f` and calls `0x17024e0` at
`0x16c0497`. The caller boxes a 56-byte object and sets tag 36.
The [named argument error path](../RE-011-evm-raw-forward-115/named-missing-position)
also calls this constructor at `0x173fa91`.

## Rust comparison

[error.rs](error.rs) names three Rust function pointers. Their
`R_X86_64_64` relocations select the constructor bodies by argument
types before comparison. The test uses the same code, message and
formatted data as the collector. Its second case covers empty messages,
absent data and the four adjacent JSON-RPC dispatch codes.

| Message | Optional data | Code bytes | Result |
| --- | --- | ---: | --- |
| `&str` | `String` | 416 | Complete match after placement |
| `&str` | `&str` | 411 | Rejected by extent |
| `String` | `String` | 338 | Rejected by extent |

This reproduces [jsonrpsee-types](https://github.com/paritytech/jsonrpsee)
0.26.2 `ErrorObject::owned` (MIT, crate SHA-256
`1a7204cbc9d1e6981affdf013033224d6cb5e4175b89474f812bc418752b6e58`).
[Cargo.lock](Cargo.lock) pins the comparison dependencies. The new
harness is MIT. No original application source or release lockfile
is known. The comparison cannot select a unique upstream release.

The FDE is `0x17024e0..0x1702680`. Raw equality is 383/416 bytes.
All 380 bytes outside nine four-byte RELA fields agree. This is the
only qualified match among 62 FDEs of this length. Binding the fields
gives all 416 target bytes. The four PC32 entries of the separate
16-byte table at `0x47e0fc` resolve to `0x170256c`, `0x17025cc`,
`0x17025a4` and `0x17025b0` for codes −32603 through −32600.
All table bytes agree. The CIE, CFA program, personality, LSDA of
21 bytes, three call-site rows and filters agree.

[records.json](records.json) records the raw differences, rejected
bodies, callee bindings, table addends, control outcomes and input
hashes. [error.bin](error.bin) contains only the unplaced independently
compiled object body. The verifier checks the GOT bindings, the
`memcpy` import and the unwind PLT slot. It rejects a shortened body,
wrong opcode, omitted relocation, redirected serializer and altered
table entry. The redirect passes a masked comparison alone.

The independent object has the same hash as the existing registration
`node115-unit-sweep-17024e0`. The caller-specific argument, error table
and corruption checks carry no additional function credit.

## Reproduction and limits

Run from the repository root with the #115 ELF installed. The default
command checks the saved packet without invoking Rust. `--rebuild`
requires Linux x86-64 and the locked crates cached offline.
[Offline log](offline.log) records the two independent Rust
compilations, two passing Rust tests and target comparison. Paths
in this log are shortened. Only the independently built tests run.

```sh
d=research/work-items/RE-011-i3922-log-size-error
python3 -B "$d/verify_error.py"
python3 -B "$d/verify_error.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[build.py](build.py) records the rustc 1.95.0 arguments. Both
compilations use one locked set of dependencies, edition 2021,
optimization level 3, overflow checks, 16 codegen units and ThinLTO.
[verify_error.py](verify_error.py) uses the repository's existing
ELF, unwind and byte-comparison readers. This is one constructor
window. It leaves the collector, the poll, serializer and drop
callees, dynamic loader and whole-node equivalence outside the claim.
No milestone changes.
