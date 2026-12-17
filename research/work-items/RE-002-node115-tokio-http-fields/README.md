# RE-002 #3929 · HTTP Extensions and HeaderMap cleanups

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [component audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json)
retired 27 aliases of `0x174e620` and 27 aliases of `0x174e670`. Their cleanup
targets differ from the canonical copies. Those IDs stay retired. This comparison
assigns each FDE its own typed source section from a single executable of the
[Hyper probe](../RE-002-node115-tokio-http-pairs/). Original canonical owners
and earlier comparisons are unchanged.

| Compiler family | FDEs | Bytes per FDE | RELA fields per FDE | Matching literal bytes per FDE |
| --- | ---: | ---: | ---: | ---: |
| `http::Extensions` | 27 | 75 | 4 | 59 |
| `http::HeaderMap` | 27 | 318 | 10 | 278 |

The original unlinked sections agree at 9,150/10,611 positions. All 9,099
positions outside relocation fields agree. The independent local link agrees
at 9,200/10,611 positions. All 378 fields remain unresolved and no complete
function is byte-identical. All 9,099 literal flips and 378 individually
omitted fields fail qualification.

## Attribution and limits

* The LLD map assigns each local FDE to an object and section. Check the
  independently linked bytes against that object and check each source relocation
  symbol against its actual local destination. The local inputs contain 37
  Extensions and 40 HeaderMap sections of the required sizes.
* Each Extensions instance calls a 365-byte RawTable cleanup. HeaderMap reaches
  a 180-byte Vec destructor and a 205-byte elements cleanup. All 27 selected
  elements helpers have distinct local addresses. Check all direct helper
  sections against the corresponding node FDE, including the allocator and
  panic cleanup where used. Check repeated allocator slots, the panic string
  and the named unwind import in both executables. The allocator check permits
  only the named MOV to LEA and TLS IE to LE relaxations in the earlier probe.
* Seventeen adjacent pairs have Extensions followed by HeaderMap 80 bytes later.
  Assign them in ascending order to distinct local pairs in the same object with
  that spacing. Assign remaining individual sites in address order without reuse.
  This is a reproducible allocation of compiler sections. The original object
  ordering, unique type instantiation and cross-packet caller assignment remain
  unproven. No callee or data receives credit. No target operand enters the build.

## Offline replay

The [checker](compare.py) uses the normal profile of the HTTP response probe.
Recheck the same two build roots from that packet, or supply `--build` on new
roots using its pinned compiler, offline crates and Ubuntu 24.04 compiler
environment. Use the repository root, Python 3, pyelftools 0.33, Capstone 5.0.7
and GNU objdump.

```sh
packet=research/work-items/RE-002-node115-tokio-http-fields
(cd "$packet" && sha256sum -c MANIFEST.sha256)
for root in work/http-pairs-a work/http-pairs-b; do
    python3 -B "$packet/compare.py" --target-dir "$root"
done
```

Both retained roots also passed `--strict-local`, including object metadata
and the [offline output](offline.log). Default replay pins the retained metadata,
validates new links against their own objects, and compares the regenerated stable
records and full source bytes. No captured or compiled executable ran.
