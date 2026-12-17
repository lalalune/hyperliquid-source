# RE-002 #3929 · Three H2 error cleanups

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The local LLD output of three distinct compiler sections matches the
three 52-byte FDEs shown below. Every unlinked section has one PLT32 field
at offset 48. The unlinked match is 150/156 bytes. The three linked bodies
match all 156 bytes without masks, injected operands or a target layout file.

| Node start | Profile | Probe start | Probe IO error | Node IO error |
| --- | --- | --- | --- | --- |
| `0x14c4a50` | normal | `0x249820` | `0x249ad0` | `0x14c4d00` |
| `0x1740d30` | wide | `0x270240` | `0x2704f0` | `0x1740fe0` |
| `0x15bde00` | medium | `0x2012c0` | `0x201660` | `0x15be1a0` |

Each selected `drop_in_place<h2::Error>` has a local symbol, an entry in a
40-byte, alignment-8 receiver's error and display tables, a reference from
Hyper's body-write error constructor, and a tail call to a 209-byte
`std::io::Error` cleanup in the same object. The local codegen units differ
even where the bytes coincide. Swapping in the medium layout changes the
last jump. All 156 individual byte flips and all three omitted object
relocations fail the corresponding comparator.

Node tables at `0x63f9388` and `0x640e718` reproduce the first two relationships.
They share Display at `0x179c1e0`. The third node copy has independent support
from the caller at `0x15c2940`, which copies the 40-byte argument to its stack,
pairs that storage with the same Display method via the GOT and calls the
cleanup on that storage before unwinding. The three IO error helpers each
reach the same allocator through four GOT operands and call the unwind PLT.
Their compiler sections and referenced table functions agree outside their
recorded relocations. They add no credit here. The type ID's referenced
16 bytes differ from both observed node tables. The [offline log](offline.log)
retains that negative. This comparison does not establish the source of the
original flags, the entire H2 or Hyper crate, all vtable data or a whole ELF.

## Replay

Use the [HTTP probe prerequisites](../RE-002-node115-tokio-http-pairs/README.md)
and set `u` to the Ubuntu GCC 13.3.0 toolchain bin directory. Supply two new
paths. The [Hyper TLS probe](../RE-002-i3929-hyper-fork-tls-tracing-log-census/harness)
retains its Cargo.lock and adds Hyper stream and jemallocator profiling
and stats. Normal uses 64 Hyper and binary codegen units, medium uses 64
and 32, and wide uses 256 each including the probe library. All profiles
use 256 H2 units. No executable is run.

```sh
packet=research/work-items/RE-002-node115-tokio-h2-error-raw
(cd "$packet" && sha256sum -c MANIFEST.sha256)
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
for root in work/http-tls-a work/http-tls-b; do
    python3 -B "$packet/compare.py" --target-dir "$root" --build
done
```

For retained outputs omit `--build` and add `--strict-local` to check the
full object and executable metadata as well. Both isolated roots agreed
under this stricter check. The [object metadata](local.json) identifies
each section, its originating object and all retained relocations. The
allocator evidence binds the C text section and its four RELA records.
