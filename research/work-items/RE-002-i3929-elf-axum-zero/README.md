# RE-002 #3929 · Axum's zero Content-Length and the static Bytes edge

RR04 ELF integration, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `32a3473a5724ae6dc0d66b5fc99a981a54ed81dc`.
Dependency attribution only. No new registry credit or gate change.

## Question

What produces and consumes the RELRO self-pointer at 0x63f7a48?
The [RouteFuture study](../RE-002-node115-dep-vendored-crates-axum-proof/README.md)
identified the two header helpers and the zero-size branch. The
[Bytes comparison](../RE-002-node115-hashbrown-bytes-static-raw/README.md)
identified the five-method tables. This comparison joins the two through
a compiled HeaderValue, checks the independent references in both arms
and follows the two HeaderMap calls out of the unequal-length caller.
This is one of the eight residual code-table edges after the
[upgrade study](../RE-002-i3929-elf-upgrade-io/README.md).

## Observations

The [report](offline.log) gives original ELF VAs, unplaced section indices,
object hashes, edge offsets and addends, full raw bodies and data. File
offsets subtract 0x1000 for .text and 0x2000 for .data.rel.ro. The .rodata
VAs are file offsets. The seed catalogue supplied no inferred address.
FDE lengths come from decoded .eh_frame records.

GOT 0x64dfcc8 resolves to 0x1463900. After the bounds comparison, the
zero test at 0x1463958 branches to 0x1463a2d. Three loads have displacement
fields at 0x1463a30, 0x1463a3f and 0x1463a4e. They read bytes 32–39,
16–31 and 0–15 of one object and store them at rsp+0xa0, +0x90 and +0x80.
The object build has the same three PC32 references with offsets 32,
16 and 0, and different stack slots. The native arm rejoins at 0x1463bbe.
The name halves at 0x4586e0 and 0x4586f0 compare equal at both the lookup
and insert. The second load at insertion uses xmm1 in the target and
xmm0 in the build.

The 40 bytes at **0x63f7a48** equal the compiled static, including two
zero pointer words. The RELATIVE edge at +8 reaches the single byte
0x30 at 0x45b845. The length is 1. The edge at +0 reaches **0x63f7a20**,
a second 40-byte object with five RELATIVE edges. Both relocation layouts
match the unplaced absolute 64-bit relocations. Of 80 equal file bytes,
24 are outside pointer storage. The static clone references its own
table at displacement offset 22. The other static table referenced
by the build on the nonzero path is distinct.

| Compiled role | VA | Complete bytes | Result |
| --- | --- | ---: | --- |
| static_clone | 0x1464390 | 30 | qualified |
| static_to_vec | 0x161be20 | 120 | qualified |
| static_to_mut | 0x161bd80 | 153 | qualified |
| static_is_unique | 0x14643b0 | 3 | raw |
| static_drop | 0x1464380 | 1 | raw |

Three references to 0x45b871 agree on the entire 200-byte decimal
pair table, from 00 to 99. Both overflow references resolve to
0x63f7b28, itoa/src/lib.rs line 224 column 1. The two unwrap sites
have matching messages and coordinates at 0x63f7a70 (route.rs 211,56)
and 0x63f7a08 (map.rs 1228,35). Build paths differ. The two debug
tables at 0x63f7aa8 and 0x63f7a88 each have one method, reaching
0x2e54d80 and 0x2e549b0 respectively. These agree with the
[HTTP Error comparison](../RE-002-i3929-elf-http-errors/README.md)
for InvalidHeaderValue and MaxSizeReached.

## Interpretation and limits

The data, branch and method bindings support Axum 0.6.20 using
http 0.2.12 HeaderValue::from_static("0") backed by bytes 1.11.1.
The missing exact-size and already-present cases skip this construction.
This does not identify the original dependency lock. The caller is
877 bytes vs 902 in #115. In particular the target calls through
0x64df948 to 0x161cc70 where the build references promotable tables.
The separate 563-byte trial used the w_h1429 lock for both libraries
and itoa 1.0.19. Multiple dependencies differ between locks.

Following contains_key at 0x14676d0 and try_insert2 at 0x1463d00
adds eight distinct FDEs including those two. The seven successful
comparisons include a shared hash helper and a repeated insert-entry
call counted once each. The 931-byte try_reserve_one at 0x14678d0
has five differences outside fields, at offsets 182–184 and 812–813.
The two compiler GOTTPOFF references name the same RandomState TLS
storage. The target uses an immediate move and a LEA, each with offset
−1104. This is consistent with linker TLS relaxation. TLS placement
and the original link command are unresolved.

Of 14 distinct FDEs, three match raw, nine match outside relocation
fields and two remain unmatched. The twelve successes have 4,609/4,890
raw bytes and 4,598/4,598 outside fields. Only compiler four-byte
PC32, PLT32 and GOTPCREL fields are excluded there. The reserve mismatch
also excludes the two four-byte GOTTPOFF fields, retaining the opcode
differences. The caller has no aligned score. No target placement or
additional twin credit. Deeper callees, unwind bytes, exact fork edits,
the nonzero conversion and executable integration remain open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc/Cargo 1.95.0.
The [probe](header.rs) retains the Router future. The [build](build.sh)
uses the vendor build1 lock for Axum and w_h1429 for tikv-jemallocator,
ThinLTO, overflow checks and saved objects. Neither executable is run.

```sh
p=research/work-items/RE-002-i3929-elf-axum-zero
bash "$p/build.sh" fetch  # omit with locked sources cached
for d in z7A z7B; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "work/$d" > "work/$d.report"
    cmp "$p/offline.log" "work/$d.report"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh directories produced identical reports. Controls include a
shifted object, truncated object and code, four wrong destinations,
one mutation per object byte and all three load displacements.
Next compare the code generation of Bytes::from(Vec) at the nonzero site.
