# RE-002 #3929 · REVM copy and storage handlers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Whole compiler sections

The eight [unlinked sections](bodies.bin) agree with the eight complete
FDEs on 3,846 of 4,102 raw bytes. Every difference lies in one of 64
unresolved RELA fields. The measured fields remain at their compiler
values. No FDE is byte-exact. The [comparison records](records.json)
retain differences, controls, source positions, call observations and
hashes. The [local build record](local.json) preserves symbols and
object provenance separately.

| Handler | Start | Raw agreement | Unresolved fields |
| --- | --- | --- | --- |
| CALLDATACOPY | `0x29977e0` | 567/615 | 12 |
| CODECOPY | `0x2997fb0` | 593/645 | 13 |
| RETURNDATACOPY | `0x2997bd0` | 604/648 | 11 |
| MSTORE | `0x29975b0` | 280/300 | 5 |
| MSTORE8 | `0x29976e0` | 224/244 | 5 |
| MCOPY | `0x29971e0` | 506/546 | 10 |
| SLOAD | `0x4330ea0` | 536/552 | 4 |
| SLOAD | `0x4f04140` | 536/552 | 4 |

The [checker](compare.py) uses the [control reader](../RE-002-node115-tokio-revm-control-raw/compare.py)
to recover the five 256-entry tables with 64 distinct PUSH, DUP and
SWAP handlers, four source positions and three complete host opcodes
per table. Tables `0x6441210` and `0x6441f00` reference the six copy
and store functions. Tables `0x6485ef8` and `0x6486c60` select the
first SLOAD. Table `0x649eea0` selects the second. Each measured opcode
is the sole entry for its FDE in that table.

## Compiler and call evidence

The [build](build.py) compiles the [host probe](../RE-002-node115-tokio-revm-host-dispatch/probe.rs)
as a separate library with the public revm-context and revm-interpreter
41.0.0 crates. The probe uses EmptyDB and a forwarding local state.
The optional_balance_check, optional_block_gas_limit and
optional_no_base_fee feature combination witnesses one compatible
layout. The [journal comparison](../RE-002-node115-tokio-revm-journal-dispatch/)
finds another. Neither the private host nor the original features,
library graph or release identity are established.

One library codegen unit produces the six boxed-context handlers.
With 16 units their lengths are 619, 637, 645, 301, 240 and 543.
The 16-unit boxed and borrowed library instantiations provide two
distinct SLOAD symbols with identical code. Their assignment is
interchangeable. A same-length CacheDB control misses 18 literal
bytes at both sites.

For the first six handlers all 23 source record references agree on
the file suffix, line and column. MCOPY also references the same
21-byte bounds message. The 13 external calls resolve to memcpy,
memset, memmove and _Unwind_Resume. The two additional compiler
helpers resize_memory_cold and set_data_from_global reproduce every
literal at `0x45244c0` and `0x5be8e10`, with 378/414 and 299/344
raw bytes. Both helpers already have independent owners.

The SLOAD calls reach `0x3ed7e80` or `0x4ef9240` for the map lookup and
`0x433bcf0` via `0x64e6d98` for storage access. Compiler helper sizes
329 and 2145 differ from native sizes 276 and 2265. These call
observations give no placement, helper or import credit. Existing
MLOAD and other opcode owners remain untouched.

## Offline reproduction

Use rustc 1.95.0, a C linker driver, GNU readelf and ld, Python 3.11+,
pyelftools 0.33 and Capstone 5.0.7. Obtain Wave 6 release/deps as d
and the offline archive directory as c from the
[host dispatch instructions](../RE-002-node115-tokio-revm-host-dispatch/README.md).

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-storage-copy
b=$(mktemp -d "$PWD/work/revm-copy.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --deps "$d" --archive "$c/revm-context-41.0.0.crate" \
    --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) captures the original objects after
ThinLTO for the [driver](driver.rs). Neither binary is executed.
GNU ld with `-r` collects cross-object references. The checker measures
each original compiler section with its own relocation list and
requires agreement with the table and merged relocation offsets.

The [early run](controls.log) had different library metadata hashes
between roots despite identical measured objects. Remapping the
temporary path stabilized the hashes. The [offline run](offline.log)
uses independent build roots with the same prebuilt Wave 6 inputs.
Add `--strict-local` to compare.py to check the local build hashes with
those exact artifacts. [REVM](REVM-LICENSE-MIT) and [Rust](RUST-LICENSE-MIT)
retain their upstream licenses.
