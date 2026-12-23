# RE-002 #11387 #11388 #3929 · Hyper executor, Tokio spawn and client cleanup

Foundation allocation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 399eef8466. Static analysis only. No captured or probe binary ran.

## Evidence

The call at ELF VA 0x15b30ac reaches the executor at 0x15e2020.
The default arm calls 0x15c8880 at 0x15e20c1. The object field at
+162 names the same Tokio spawn definition compared below. Its caller
Location at 0x64017d8 names z_forks/hyper-fork/src/common/exec.rs
46:21. Hyper 0.14.16 uses 49:21 for tokio::task::spawn. The observed
three-line difference does not identify a specific private edit.

The boxed arm points to the vtable at 0x6401830. Its 504-byte size,
alignment 8 and two pointer slots agree. Both emitted symbols at
offsets 0 and 24 compare successfully to the RELATIVE destinations
0x15dfb30 and 0x1607670. The executor's unwind path calls a 774-byte
ProtoClient cleanup at 0x15db000. This also agrees. The spawn path
has four references to the 792-byte IntoFuture drop at 0x15bc820.

The Conn drop is called at 0x16f1bd5 and 0x16fa8b7. Its first two
GLOB_DAT slots 0x64dfe68 and 0x64dfe70 name SSL_free and BIO_meth_free,
requiring OPENSSL_3.0.0 in libssl.so.3 and libcrypto.so.3. The TryFlatten
cleanup is called from 0x2b72d9b and 0x2b7780f, the latter inside the
[previously compared Map poll](../RE-002-node115-part-vendored-crates-13-hyper-client-map/).
These are selected direct calls. Full caller identity remains open.

## Implementation and comparison

Two builds from the [TLS lock](../RE-002-tls-shutdown-conversion/Cargo.lock)
use Hyper 0.14.16, hyper-tls 0.5.0, Tokio 1.53.1, futures-util 0.3.31
and bytes 1.11.1. They compile the [HTTPS consumer](../RE-002-tokio-hyper-envelope/https.rs)
as an rlib with 17 codegen units and the driver with 16. The 16-unit
library control still qualifies for the executor, but the same spawn
symbol measures 549 bytes and TryFlatten measures 460. None of these
experiments uniquely identifies the original build flags.

| Complete FDE | Compiler symbol family | Prior raw | New raw | Fixed equal |
| --- | --- | ---: | ---: | ---: |
| 0x15e2020..0x15e2121 | Exec::execute | 197 | 213/257 | 213/213 |
| 0x15c8880..0x15c8ad8 | tokio::task::spawn | 474 | 499/600 | 497/497 |
| 0x16f21f0..0x16f22ed | HTTP/1 Conn drop | 186 | 199/253 | 193/193 |
| 0x2a98950..0x2a98a17 | TryFlatten drop | 162 | 165/199 | 159/159 |

bodies.bin contains full unlinked STT_FUNC sections at the offsets in
records.json. PC32, PLT32 and GOTPCREL mask four bytes apiece. The
one GOTTPOFF relaxation for Tokio CONTEXT rewrites 4c8b3d00000000 at
spawn +94 to 49c7c7d0eeffff, preserving r15 with thread offset -0x1130.
The repository comparator verifies the opcode and register and the
probe checks the exact displacement separately. Removing any of 61
fields, flipping one bit in any of 1,062 fixed bytes or altering any
of the three rewrite opcode bytes rejects. CFI agrees after trailing
zero padding and the LSDA bytes agree. No placement or twin credit.

Twelve of 17 additional helpers qualify. Five extents differ, recorded
as source versus node in offline.log. They are multi-thread bind at
0x1602c10 (299 vs 606), TCP cleanup at 0x16f3e80 (210 vs 200), H1
state at 0x16f3bd0 (300 vs 321), client connect at 0x2aab140 (1,474
vs 942) and Oneshot at 0x2aaa7c0 (234 vs 235). No helper registrations,
full fork identity, link closure, runtime or gate change. Next compare
the bind callee with a second multi-thread consumer.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e), Python
3.12, pyelftools 0.33 and Capstone 5.0.7. Prepare the locked cache as
in the TLS packet. The three build scripts record all flags, including
ThinLTO, opt-level 3, overflow checks and jemalloc.

```sh
for part in tls-shutdown-conversion tokio-hyper-envelope envelope-short-cleanup; do
    bash research/work-items/RE-002-$part/build.sh
done
p=research/work-items/RE-002-hyper-executor-spawn
python3 "$p/probe.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
