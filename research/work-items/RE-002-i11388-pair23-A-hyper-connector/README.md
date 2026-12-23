# RE-002, #11388 — Hyper connector and HTTPS guard in two source crates

Component: transport dependencies. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The cited patch and
probe inputs were unchanged at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The source, lockfiles and tests were built in an isolated overlay. No node,
visor, DNS, chain, socket, handshake or test of a live service was used.

## Question and result

Can the previously isolated override models run as one Hyper library, and
does the HTTPS guard use that library? The two licensed crate candidates are
[Hyper](../../../src/hyper-fork/FORK.md) and [hyper-tls](../../../src/hyper-tls-fork/FORK.md).
The latter builds against the former. The upstream archive digests, commit
IDs and complete change lists are in those files. [check.py](check.py)
authenticates both cached archives and compares all 72 source and license
files. Only Hyper's client/connect/http.rs differs in that set. The
manifest and test changes are separate. This is a partial replacement.

The [config comparison](../RE-002-hyper-config-map/README.md) found that
the map changed the scheme test displacement from 0x50 to 0x70, but the
trace line was 279 instead of 287. The setter now lives with the other
copy-on-write setters, before the scheme check. This produces **both**
the 0x70 displacement and the 287:5 callsite location alongside the
actual URI override and the late formatting from the
[DNS caller probe](../RE-002-hyper-dns-caller/README.md). These are
constraints on the reconstruction. They do not identify a unique edit.

## Evidence

All addresses are linked ELF VAs. The checker authenticates the whole
binary, reads each selected .eh_frame record at its FDE VA and checks
the PC-relative start and complete range against the preselected bounds.
The authenticated image uses .text file offset = VA minus 0x1000 and
.data.rel.ro file offset = VA minus 0x2000. The tables and Location
pointers are resolved through R_X86_64_RELATIVE addends.

- At `0x2e7d610+43`, `80 7e 70 00` tests the configuration byte at +0x70.
  Five object PC32 fields at +218/+240/+272/+588/+833 bind to the
  target callsite `0x64f2ce0`. The metadata at `0x645a180` leads back
  to that callsite and to the tracing event name ending in http.rs:287.
  The PC32 at +901 points to `0x645a1f8`, whose Location is
  `z_forks/hyper-fork/src/client/connect/http.rs` 287:5. The compiled
  metadata and Location also contain line 287 and the Location column
  is 5. The compiler's source path differs and no path is masked.
- The duplicate and timeout Locations `0x645a110` and `0x645a230`
  identify 494:21 and 546:55. The compressed format strings at
  `0x44be0e` and `0x44e4d0` distinguish a second matching key from
  the sole overridden address. The [prior URI caller](../RE-001-i11388-r6w19-hyper-override-uri/README.md)
  establishes the displayed URI as input. The original request can
  have been normalized earlier.
- TLS normal and forced-error poll slots `0x6440d68+24` and
  `0x6440e00+24` point to `0x294f520` and `0x2a35030`. The associated
  HTTP future table `0x6446298+24` points to `0x2a64e20`. The
  forced-error format slot `0x6440da8+32` points to `0x2e9a640`,
  with the 36-byte message at `0x6247ac`. See the
  [caller and guard evidence](../RE-002-node115-dep-forks-hyper-tls-fork-proof/README.md).

## Implementation and comparison

The [staticlib probe](probe/src/lib.rs) keeps the actual connector builder
and call future. Cargo 1.95.0, Linux x86-64 rustc 1.95.0, ThinLTO,
opt-level 3, overflow checks, three root CGUs and saved temps. Two
compilations of the probe reused dependency artifacts. The selected
compiler bodies and measured results agreed on both passes. These
results use the default Rust allocator in a static library. The earlier
jemalloc and TLS executable probes have a different build context.

| Full target FDE start | Target bytes | Candidate bytes | Result |
| --- | ---: | ---: | --- |
| 0x2e7d610 | 964 | 964 | 822 raw, 816 of 816 fixed bytes equal |
| 0x2e7c100 | 5,385 | 5,335 | extent mismatch |
| 0x2e7d9e0 | 367 | 353 | extent mismatch |
| 0x2e7db50 | 3,229 | 3,592 | extent mismatch |
| 0x159d600, 0x17457f0, 0x2a64e20 | 5,303 / 10,479 / 5,380 | 10,227 | shared HTTP call candidate, three mismatches |
| 0x15aeae0, 0x16f6f90, 0x2b11c60 | 3,820 / 3,878 / 3,820 | 4,342 | large Pin poll candidate, three mismatches |

The generic poll is a candidate selected by the compiler's symbol and
extent, without a unique type attribution claim. One of ten selected
comparisons has equal extent. No partial or padded alignments.
[records.json](records.json) gives full body hashes, target FDE
addresses, and all 37 four-byte PC32, PLT32 or GOTPCREL fields of the
aligned object. The recorded destinations are the symbol base or slot
from field VA + target displacement minus object addend. No placement,
other masks or TLS relaxations. The checker rejects truncation, a
one-byte shift, a 0x70-to-0x50 displacement mutation and omission of
the first relocation. The aligned FDE is already registered.

The four Hyper Service tests cover conflicting path and query patterns
with the same address, scheme admission, DNS error precedence, copy-on-write
and empty resolution. The HTTPS guard test checks five dispatch cases and
the actual error string with a transport that returns immediately. The
[private test harness](vectors.py) reads only literal inputs and archived
observations from [the prior packet](../RE-002-i3929-hyper-fork-patch-emulation/README.md).
It compiles a temporary copy with a unique test package name, exposes
the constructor, and replaces only the socket-opening helper with a
recorder that returns errors. A first attempt reused the production
rlib and failed with E0599. The separate package identity fixed it.

All 24 constructor cases and nine representable remote attempt sequences
agree with the archived observations. These tests check address selection,
attempt order and duplicate panic, excluding allocator behavior, log output
and malformed native enum states. The OOM case and two sentinel cases are
excluded. Two further tests check the timeout division panic and separate
per-family budgets when a single override is shared. No execution of
captured code or instructions. See [offline.log](offline.log).

## Reproduce

From the repository root with both archives and locked dependencies in
the Cargo cache, Python 3.12 with pyelftools and the Rust 1.95.0 Linux
x86-64 target installed. Use fresh output paths. The script checks the
two current builds against each other and the ELF. Local dependency paths
can change compiler symbol suffixes, so a relocated checkout can emit
different labels in the JSON. The tests and static comparison need no
network. The host here was Apple Silicon macOS.

```sh
p=research/work-items/RE-002-i11388-pair23-A-hyper-connector
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/i11388-connector"
obj="$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
first="$CARGO_TARGET_DIR/first"
mkdir -p "$first"
shasum -a 256 -c "$p/inputs.sha256"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/hyper-fork/Cargo.toml --offline --locked --features full --test connector
cargo +1.95.0 test --manifest-path src/hyper-tls-fork/Cargo.toml --offline --locked --test guard
python3 -B "$p/vectors.py"
RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --manifest-path "$p/probe/Cargo.toml" --offline --locked --release --target x86_64-unknown-linux-gnu
cp "$obj"/hyper_connector_probe-*.hyper*.rcgu.o "$first/"
touch "$p/probe/src/lib.rs"
RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --manifest-path "$p/probe/Cargo.toml" --offline --locked --release --target x86_64-unknown-linux-gnu
python3 -B "$p/check.py" "$first" "$obj" > "$CARGO_TARGET_DIR/records.json"
```

The additional command below failed in openssl-sys 0.9.118, as this
host lacks the target OpenSSL development files and cross pkg-config
configuration. Native TLS on macOS uses Security Framework. The host
result cannot validate Linux OpenSSL. The initial historical TLS lock
also required unavailable openssl-macros 0.1.2 and schannel 0.1.31.
An offline Cargo update of those two packages selected 0.1.1 and
0.1.30 and syn 2.0.119. The delivered lock records those differences.

```sh
cargo +1.95.0 check --target x86_64-unknown-linux-gnu --manifest-path src/hyper-tls-fork/Cargo.toml --locked --offline
```

## Remaining work

No new registry or component gate credit. These two independent crates
are not wired into hl-node. The fork audit and catalogue still need an
integrated revision. The other private crates, all unmatched polls and
0x2a1fd20, complete helper identities, data paths, vtables, unwind and
whole-ELF closure are open. Next compare this pair with the Linux
OpenSSL and allocator inputs of the [TLS caller probe](../RE-002-tls-override-call/README.md)
and check the 2,216-byte normal poll on that same build.
