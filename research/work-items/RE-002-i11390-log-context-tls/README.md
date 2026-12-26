# RE-002 #11390 · Lazy TLS initialization for the logging context

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. One full ELF VA
interval `[0x4752e40,0x4752f69)` under foundation / rust-std (#3929).

## Evidence

The [log-mdc lookup study](../RE-002-node115-dep-vendored-crates-log-mdc-proof/)
found 63 and 306-byte slow initializers against the node's 297 bytes.
A fresh [Rust model](context.rs) uses the standard thread_local macro
and a RefCell containing a string map. Keeping the inner initializer
out of line with a cold callsite threshold of 10 gives the full 297-byte
function. Restoring 25 yields 306 bytes.

The accessor at `0x47381a0`, through slot `0x6494600`, passes FS:0
minus 0x518 to its tail jump at `0x47381cb`. The state byte at +56
selects initialization, the live pointer or a null return. A supplied
value is taken from the argument slot. Otherwise the initializer
constructs a fresh map. Its destructor at `0x4752fe0` writes state 2
and calls the same raw table drop at `0x47426e0` used in the initializer.
The registration slot `0x64e0510` resolves to `0x5ca0d20`.

## Where the 16 TLS bytes come from

The **inner** thread-local slot is separate from the log context.
At `0x4747b2b` a different HashMap caller loads FS:0 and uses
`lea rdi,[rdi-0x450]` before calling `0x4752de0`. Its state test
independently uses -0x450. The initializer calls that same helper
at `0x4752f3f`. The object identifies the inner symbol as
`RandomState::new::KEYS`. No thread-local contents were read.

| Decimal offsets | Rust object | Link operation |
| --- | --- | --- |
| 91–94 | 66 48 8d 3d | TLSGD prefix |
| 95–98 | four zero bytes | TLSGD field with addend -4 |
| 99–102 | 66 66 48 e8 | paired call prefix |
| 103–106 | four zero bytes | PLT32 field for __tls_get_addr with addend -4 |

The x86-64 general-dynamic to local-exec transformation replaces these
16 bytes with `64 48 8b 04 25 00 00 00 00 48 8d 80` followed by the
independent signed displacement `b0 fb ff ff`. The replay checks the
exact object template and both relocation records. It also calls the
repository's `tlsgd-gd-le` verifier. The other nine fields use the
object's addends and fixed symbol or GOT bases. The two loads at +169
and +180 refer to the same 32-byte constant at offsets 0 and 16.
The replay checks that constant, its pointed-to 16-byte group, the
panic message and its lazy.rs source location. CIE and CFA agree.
There is no LSDA in either frame.

The raw object matches 252/297 bytes. The 11 four-byte fields and
eight extra TLS instruction bytes leave 245/245 matching fixed bytes.
The placed body matches 297/297. Only the standard-library initializer
receives credit. The external accessor, helper, destructor and data
are contextual evidence. This does not establish the crate version
or the original map types uniquely.

## Reproduction

From the repository root with Python 3 and rustc 1.95.0 plus the
x86_64-unknown-linux-gnu standard library, run

```sh
d=research/work-items/RE-002-i11390-log-context-tls
python3 "$d/replay.py" | diff -u "$d/offline.log" -
python3 -m unittest discover -s tests -p test_log_context_tls_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The script requires two independent object builds to agree. Use
`--write` to regenerate records.json and placed.bin. Neither the
captured executable nor compiled probe runs. Tests reject the outer
offset in place of the inner one, a shifted resolver, wrong addends,
a changed pointed-to literal and a bit flip at each TLS template byte.
