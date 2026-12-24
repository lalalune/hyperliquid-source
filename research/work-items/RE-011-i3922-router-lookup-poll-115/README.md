# RE-011 #3922 · The single-request lookup shared by both router paths

Which parser, callback and error branches run inside the lookup awaited at
`0x2e3d46e` and `0x2e3e745`? The [independent Rust probe](harness/src/main.rs)
reproduces the complete poll and three previously unmatched direct callees.

The sole static target is Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. The probe tests execute
independently built Rust only. No captured binary or running service is required.

| Node FDE | Rust instance | Raw equal | RELA fields | Fixed equal | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x2e38640..0x2e3941e` | first-party lookup poll | 3296/3550 | 64 | 3294/3294 | 27 |
| `0x1d78410..0x1d7857f` | `serde_json::from_str::<jsonrpsee_types::Request>` | 338/367 | 8 | 335/335 | 5 |
| `0x2dd99f0..0x2dd9a69` | `drop_in_place::<Result<Request, serde_json::Error>>` | 99/121 | 6 | 97/97 | 3 |
| `0x2df9330..0x2df937b` | `drop_in_place::<http::Extensions>` | 59/75 | 4 | 59/59 | 2 |
| **Total** | | **3792/4113** | **82** | **3785/3785** | **37** |

The [shard](../../byte-windows/evm-rpc-router-lookup-poll.json) registers the
first-party poll alone. The linked builds also bind the three callees to
their respective calls. Existing entries `node115-i3929-hse2-1d78410`,
`node115-i3929-hse-2dd99f0` and `node115-tokio-http-fields-2df9330` cover
those functions. No full-component gate changes.

## Observed calls and data

The caller FDE `0x2e3cb60..0x2e3ed03` polls this same function with frames at
`+0x370` and `+0x428`. The lookup state byte at `+0xf4` indexes the four-entry
table at `0x6163e8`. Its relative destinations match the independent link.

| State | Destination | Observation |
| ---: | --- | --- |
| 0 | `0x2e38671` | Clears drop flags, reads Methods, string and IP captures |
| 1 | `0x2e391df` | Calls resumed-after-return panic helper |
| 2 | `0x2e391d2` | Calls resumed-after-panic helper |
| 3 | `0x2e386ff` | Resumes the boxed future at `+0xc0` using vtable `+0xc8`, method slot `+0x18` |

The pending path writes return discriminant 2 and state 3. The completed path
writes state 1. The unwind exit writes state 2. Both panic calls share the
Location descriptor `0x6452da8`, resolving to `evm_rpc/src/method_router.rs:198:112`.
The corresponding probe location is `src/main.rs:23:85`.

The [earlier JSON probe](../RE-011-i3922-evm-rpc-json-from-str/README.md) at
`0x1d78040` checks JSON syntax. On success the router calls `0x1d78410` at
`0x2e38853`. On a request decoding failure it drops the result and tries
[InvalidRequest](../RE-011-i3922-router-callees-115/README.md) to recover an ID.
The following selector stores lead to `0x22d0150`. That helper loads the
discriminant at `+0x30` and switches on the table at `0x5e9404`. The selected
arms load the signed numbers below.

| Store | Selector | Arm | Code | Message |
| --- | ---: | --- | ---: | --- |
| `0x2e38902` | 0 | `0x22d0177` | -32700 | Parse error |
| `0x2e38a51` | 2 | `0x22d0185` | -32600 | Invalid request |
| `0x2e38d38` and `0x2e3917e` | 3 | `0x22d018c` | -32601 | Method not found |

On the request path the clone of the ID precedes `Params::new` and IP insertion.
The matched poll uses `Methods::method_with_name` with a 40-byte hash bucket.
A name hit retains the registered method and raw input at `+0xa0` and `+0xb0`
before selecting the callback. Tag 0 calls the synchronous slot at `0x2e39044`.
Tag 1 converts both arguments to owned values and invokes the asynchronous slot at
`0x2e3913b` with connection ID 0. Both supply a response limit of `0x100000`.
Other callback tags take the second method-not-found branch. A missing key takes
the first branch. This explains why only the latter lacks a registered method name.

The model returns a response, the raw input and an optional method name. The
[previous cancellation probe](../RE-011-i3922-lookup-drop/README.md) independently
established borrows across the await. Here the three fields, their construction
order, and direct calls from two paths reproduce the poll and its drop layout.
The source identifiers and the exact historical type declarations remain inferred.

## Evidence and limits

[compare.py](compare.py) resolves the actual linked poll calls to select the local
destructor copies. The 83-byte result destructor elsewhere in this same build has
the same Rust type but a different extent. [bodies.bin](bodies.bin) contains intact
post-ThinLTO Rust STT_FUNC bytes extracted before linking. [records.json](records.json)
retains object RELA, compiler symbol names, linked bytes, direct call sites, GOT and
PLT bindings, raw differences, FDE and LSDA records and uncredited helper comparisons.
Only 7 PC32, 38 PLT32 and 37 GOTPCREL four-byte fields are excluded. There are no
instruction rewrites. The complete CFI and LSDA bytes agree, including the poll's
two-byte ULEB type-table offset. Both clean builds gave the same linked ELF digest
and the same complete records. The link of the probe has its own addresses.

Of 23 auxiliary function pairs, 15 agree outside their own link fields. The
equal-length bodies at `0x22d0150`, `0x2f1efb0` and `0x2f1f080` differ. Five other
bodies differ in length, at `0x635de30`, `0x6355830`, `0x29f5f00`, `0x1f1ce50` and
`0x1d75420`. A different [extension probe](../RE-011-i3922-router-callees-115/)
matches `0x29f5f00`. The branch arms above were decoded directly in the target.
Neither the auxiliary helpers nor the two-call driver receive credit here. The driver
only supplies an await inside and outside an iteration. It does not implement the
outer transport, batch response builder, router construction or a complete node.

The locked build uses rustc 1.95.0, ThinLTO, overflow checks, 16 final codegen units,
one unit for jsonrpsee-types and LLVM cold-callsite threshold 55. The one-unit
dependency keeps `Params::new` out of line, and retaining the borrowed string
destructor reproduces the exceptional cleanup. Threshold 60 instead yielded a
3,531-byte poll in a probe with the same logic. These are reproducible build
choices. The node's historical compiler configuration remains unresolved.

## Reproduction and controls

On Linux x86-64 with Python 3.12, pyelftools 0.33, Rust 1.95.0 and the locked
crates cached, run the following from the repository root. The default replay
needs only Python and the materialized target.

```sh
d=research/work-items/RE-011-i3922-router-lookup-poll-115
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/compare.py"
mkdir -p work
o=$(mktemp -d "$PWD/work/router-lookup.XXXXXX")
bash "$d/build.sh" "$o/a"
bash "$d/build.sh" "$o/b"
bash "$d/build.sh" "$o/control" half-limit
python3 -B "$d/compare.py" --build "$o/a" --build "$o/b" --half-limit "$o/control"
(cd "$o/a/input" && CARGO_TARGET_DIR="$o/a/target" RUSTFLAGS=-Csymbol-mangling-version=v0 \
 cargo +1.95.0 test --release --locked --offline)
python3 -B tests/test_evm_rpc_i3922_router_lookup_poll_115.py
```

[Offline results](offline.log) include a 512 KiB control with identical extent
and fields. Four fixed bytes change, at offsets 2538, 2562, 2791 and 2807. The
verifier also rejects a low-bit mutation at every byte position including every
masked displacement, omission of each individual field and short, long or shifted
bodies. Rust tests cover parse failures, recovered and missing IDs, a missing
method, synchronous dispatch, an unsupported callback, the extension address,
argument limits, and suspension, resumption and cancellation of a pending request.
