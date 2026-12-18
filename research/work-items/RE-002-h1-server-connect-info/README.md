# RE-002 #3929 · Hyper server dispatch and Axum connection info

Foundation, vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0fe1fc5ab2. Does an Axum service carrying the peer address
explain the field offset in the server's HTTP/1 receive path?

## Observation

The [prior candidate](../RE-002-i3929-harness-same-extent-census/)
reproduces with the unmodified locked HTTP harness. At ELF VA 0x2a6bae6
the node loads r14 from rbx+0xc0. The plain Router build emits
4c 8b b3 a0 00 00 00. Changing the service constructor to
`into_make_service_with_connect_info::<std::net::SocketAddr>()`
changes only byte +617, from a0 to c0, in the unlinked recv_msg body.
The previous compiler comparison remains under prior_candidate.

| Complete FDE and STT_FUNC | Build | Raw equal | Fixed equal | RELA fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| Server::recv_msg [0x2a6b880, 0x2a6bc3f) | default and six library CGUs | 890/959 | 883/883 | 19 | 64 |
| HttpService::call [0x2e2fba0, 0x2e2ff0e) | two library CGUs | 747/878 | 746/746 | 33 | 124 |

Two fresh outputs agree for each positive comparison. bodies.bin
concatenates the two compiler bodies with zero PC32, PLT32 and GOTPCREL
operands. Only the indicated four-byte fields are masked. CFI agrees
after removing trailing zero padding and all emitted LSDA bytes match.
A one-bit mutation, one-byte shift or omission of the first relocation
rejects each result. records.json gives field offsets, decoded node
destinations, negative comparisons and raw instruction evidence.

Calls at 0x2a6658b, 0x2b033cd and 0x2b03f71 reach recv_msg. At
0x2a6bae1 it calls 0x2e2fba0, also reached from 0x2a68944. At
0x2e2fbb7 the service takes pointers to service+0xa0 and request+0xd0.
The +43 compiler relocation identifies Extensions::insert at 0x29f6a60.
It qualifies on 356/356 fixed bytes of 436. Its 32-byte allocation
and two vector loads at 0x29f6ac0 independently support the width of
the additional service field. The 16-byte key at 0x452050 differs
from the probe's key. SocketAddr is a sufficient layout hypothesis.
The exact type and historical dependency graph remain unresolved.

## Negative results and scope

The matches use different codegen contexts. With default units, the
service spans 1,308 bytes in the plain build and 484 with connection
info. Six units give 875 and also reproduce the 488-byte RouteFuture
cleanup at 0x2a981d0. Two units give the exact service extent but
1,068 bytes for recv_msg. No single build reproduces the pair here.

Of seven direct helpers checked from the default positive recv_msg,
three qualify. HeaderMap drop differs inside its 318-byte extent.
RouteFuture, Request drop and the service have different extents.
The slash literal matches. Five Bytes static function pointers are
located through 0x6453c10, with method identity still open. Of ten
direct helpers checked from the two-unit service, four qualify.
Three have different extents and three have 16 fixed differences each
at 0x2a8e250, 0x2a8e9e0 and 0x29f7060. No helper or twin credit.
GOT identity, recursively linked data, CIE, personality, independent
LSDA ends and final placement remain open. No gate change.
Next constrain the TypeId inputs for those two PathRouter calls.

## Reproduce

From the repository root use the original locked probe with Hyper
0.14.29 full, Axum 0.6.20, http 0.2.12, h2 0.3.26 and Tokio 1.53.1.
The sole source change is in connect.patch. The dependency sources
are unchanged. The release profile enables ThinLTO and overflow checks.
Use fresh output trees. Static analysis only, no executable run.
Compiler and input hashes are in offline.log.

```sh
h=research/work-items/RE-002-i3929-http-h2-hyper-tls-census/harness
p=research/work-items/RE-002-h1-server-connect-info
cp -R "$h" work/i14ax
patch -d work/i14ax -p1 <"$p/connect.patch"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
cargo +1.95.0 build --release --locked --offline --manifest-path "$h/Cargo.toml" --target-dir work/i14ax-plain
for copy in a b; do
  for n in default 2 6; do
    set --
    if test "$n" != default; then
      set -- --config "profile.release.package.hl_i3929_h2_lib.codegen-units=$n"
    fi
    cargo +1.95.0 build --release --locked --offline --manifest-path work/i14ax/Cargo.toml --target-dir "work/i14ax-$copy" "$@"
  done
done
python3 "$p/server.py"
python3 "$p/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_census_115
make verify catalogue-check
```

Regenerate with server.py --write, register.py --apply and make
catalogue. The new service uses the vendored-crates-01 shard containing
neighboring Hyper 0x2e2f9a0. The server retains its original registry ID.
