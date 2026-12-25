# RE-002 #3929 — Linux x86-64 #115 listener registration through libc

Tested base `3ec973d625a1aced38545d4d46000651ed099323`. Sole ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker local23-libc. The verifier, pure Rust oracle, stdout, report and
relative manifest are the entire change. Static target reads only.

## What the two unmatched bind polls request

The [bind investigation](../RE-012-node115-listen-bind/README.md) identifies
the retry futures. The catalogue still records unequal extents of 2727 and
2722 versus 2429 source bytes. This proof follows the descriptor and
interest through registration, independently of recovery of those futures.

* At 0x2a64985 and 0x2b90de7 the input dword at stack +4 survives an
  intervening call in EBP and is copied to stack +0x78. The calls at
  0x2a649b4 and 0x2b90e16 pass its address in RSI and 3 in EDX.
  In 0x5cf2580 the handle selection leaves both arguments intact.
  If enabled, 0x5cf25b0 calls 0x5cef190. R12 saves the descriptor pointer,
  R13 the interest and R14 the handle. The log checks four actual FDEs
  and every direct jump boundary. The five indirect jumps per poll remain
  outside the proof. Entry into the two blocks is conditional.
* On the uncontended allocation path, 0x5cef1c0 uses RELATIVE slot
  0x64ecc70 to [RegistrationSet::allocate](../RE-002-node115-tokio-readiness-link/README.md)
  at 0x5cf90a0. For the non-1 result, RDX passes through R15 and [rsp]
  into RAX. The 129 bytes at [0x5cef208,0x5cef289) build the event.
  The call through 0x64e12c0 is epoll_ctl@GLIBC_2.3.2 with epfd from
  handle +0x40, operation ADD (1), fd from the poll's dword, and a pointer
  to stack +8. The packed record holds **0x80002005** (edge triggered,
  read, peer half-close and write) and the allocation result plus 128
  at offset 4. This gives a specific listener subscription even before
  accept. A signed negative return reaches __errno_location@GLIBC_2.2.5
  via 0x64dffc8. No claim about subsequent cleanup or runtime success.
* The [driver comparison](../RE-002-node115-tokio-driver-link/README.md)
  already places both helpers. Re-extraction from wave6 and ThinLTO wave3
  census bodies yields 27/201 and 48/648 unequal raw bytes respectively,
  all within the 8 and 16 reported fields. The log lists every offset.
  The prior linked bodies equal the ELF. No new complete window or gate
  credit is proposed. Coordinator candidates are the two poll edges and
  the packed-event semantics inside the registered add_source.

## Source comparison and limits

The independent net-utils async-tcp feature reaches tcp/incoming.rs
Listener::bind_once, Tokio TcpListener::bind, PollEvented::new (read |
write), Registration and Handle::add_source. Mio's selector registers
libc::epoll_event. Cargo's path patch selects libc 0.2.191 (MIT OR
Apache-2.0), with default and std. The named manifest SHA-256 is
`c8e45fe04427917e1bbadf4b628353571c9a0f2574971231814bb71dc6a86f1f`.
All 452 files matched the cached crate of SHA-256
`65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a`,
including VCS metadata naming ccc2ff4aaab962f7fde7b8edda7379c045b1ca12.
This checks local divergence against that archive only.

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) supply no
Rust libc pin. The ELF has the unversioned Mio events path at file
offset 0x44fb37 and the dynamic libc.so.6 name. Neither establishes
the Rust crate version, fork state, build graph or feature selection.
No historical version lead is promoted.

The verifier builds locked net-utils offline with two jobs. It extracts
the actual 103-byte Mio 1.2.5 IoSourceState::register and its two
GOTPCREL relocations. Direct rustc builds of libc without feature cfgs
and Mio with the same three features reproduce all 103 bytes and both
relocations. The Linux time cfg comes from the real build script.
Standalone Cargo --no-default-features could not resolve optional
rustc-std-workspace-core offline. The direct comparison concerns this
object only. Link directives can still differ (libc src/lib.rs lines
138–144). The target inlines the conversion with different registers
and priority arithmetic. This interface cannot discriminate std.

In work/ the verifier wraps the licensed Tokio 1.53.1 to_mio method in
a trait and qualifies Mio's Interest parameter in interests_to_epoll.
Only this pure local oracle runs. Its one-byte Mio representation is
compiler-specific. The bounded interpreter checks both decoded builders
against the source results for all 15 nonempty Linux interest subsets
and three synthetic token bases, including carry across bit 32. ERROR
adds readable even alongside writable. Only mask 3 is established here
for the two callers. Corrupting RDHUP in a disposable input changes
12 cases, including both callers' mask. No normalization or target
execution. The oracle checks layout and arguments, without claiming
kernel behavior, allocator internals or a whole-function match.

## Offline replay from repository root

Rust 1.95.0 (59807616e), x86_64-unknown-linux-gnu, GNU binutils 2.42,
Python 3.12, Capstone 5.0.7, pyelftools 0.32. Baseline make doctor and
make verify passed (exact rebuild readiness false). The optional final
command repeats the check with the cached archive, reporting to stderr.

```sh
P=research/work-items/RE-002-node115-local23-libc-proof
mkdir -p work
python3 "$P/verify.py" > work/local23-replay.log
cmp "$P/offline.log" work/local23-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" ~/.cargo/registry/cache/*/libc-0.2.191.crate | cmp "$P/offline.log" -
```
