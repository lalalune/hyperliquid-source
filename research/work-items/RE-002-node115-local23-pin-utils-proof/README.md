# RE-002 #3929 · Does the #115 HTTP receive path identify pin-utils?

Foundation / vendored-crates, worker local23-pin-utils. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3ec973d625a1aced38545d4d46000651ed099323`. This packet adds the
verifier, offline result, interpretation and manifest only. Static analysis.

**The registered compiler specimen requires no pin-utils.** The two native
copies support a one-poll receive operation. Neither establishes the macro
provider. The new comparison predicts ten of fourteen remaining rel32 fields
using evidence outside those operands. This accounts for 39 of 55 unequal
bytes in two existing windows. No new window, registry edit or gate credit.

## Source and feature boundary

The Cargo requirement 0.1.0 at futures-util 0.3.31 permits pin-utils 0.1.1.
The locked net-utils path patch selects 0.1.1, with no crate features.
The verifier compares both vendored manifests and every src file to the
digest-checked public archives (MIT OR Apache-2.0 for pin-utils, recorded
VCS commit 1c8fe452e3f22c76cb35f4b171f090bf2d50890c). No local source
divergence there. Cargo tree excludes it by default and includes it via
peer-stream with futures-util defaults disabled. src/tcp/peer.rs uses
Box::pin, unfold and next. Its tick stream provides no now_or_never call.

The actual pin_mut! call is in futures-util src/future/future/mod.rs:600.
The two archived wave4 records name thinlto_sv2. The corresponding
RE-002-node115-thinlto-std-vendor-census/sv2 lock has futures-util 0.3.34
and no pin-utils. That published implementation calls core::pin::pin!.
The wave4 candidate list spans multiple builds. Reading it as an exact
0.3.31 binding would misidentify the selected compiler input.

verify.py compiles both licensed generic methods to optimized MIR using
rustc +1.95.0, edition 2018, x86_64-unknown-linux-gnu, opt-level 3,
overflow checks, no optional features, the local futures-core/task 0.3.34
and pin-project-lite 0.2.19. Only 0.3.31 receives the pin_utils extern.
The extra move through _5 in 0.3.31 precedes the same mutable borrow,
Pin construction and single Future::poll. The log records checked MIR
excerpts. This is a generic comparison, without a fresh monomorphization
or full sv2 rebuild. Machine bytes and ELF relocation records come from
the preserved wave4 compiler output and external-slots-link partial link.

The ELF agrees with RE-002-build-provenance and the node115 vendor
inventory on eight futures-util paths beginning at file offset 0x4327bd.
Neither pin-utils spelling occurs. Macro expansion can erase such evidence.
Hyper 0.14.29 is a public source comparator. Its H1 recv_msg error branch
closes the receiver and tries to recover a queued request, and dispatch
try_recv calls inner.recv().now_or_never(). Exact target fork, version,
features, private edits and the presence of pin-utils elsewhere remain open.

## Native evidence

All addresses below are ELF VAs in hex. The verifier reads the actual
PC-relative FDE headers at indexed offsets and checks extents, catalogue
body hashes for named functions, decoded direct calls and selected basic
blocks. The first parent is an unnamed enclosing FDE. No parent identity
is needed. The seed list is empty.

| Parent | recv_msg → now_or_never | sibling poll_recv → Rx::recv | raw equal | remaining unequal |
|---|---|---|---|---|
| 14ddb10 | 14cfa80 → 15b5c20 | 15aff60 → 14e1e90 | 196/224 | 8 |
| 16d05d0 | 16cae70 → 16b3b60 | 16d3c40 → 16f6270 | 197/224 | 8 |

Each parent calls both branches. The sibling's first direct call selects
the 489-byte Tokio implementation independently of the tested call at
decimal offset 93. Both helper bodies write 3 once and 4 twice at +0x110.
The ordinary poll path checks 4. Both recv_msg callers initialize a future
at rsp+0x90 with state byte zero at +0x10 and pass output at rsp+0x1b0.
The four signed table entries select local offsets 0x49, 0xb2, 0xa3, 0x4e.
First poll loads the receiver at +0, suspended poll at +8. They converge
on one call. The code propagates tag 4 directly or copies 0x120 bytes.
The caller branches unsigned above 2 on the returned tag at +0x110.
This separates the queued payload range from both non-payload outcomes.
Interpreting 4 as pending and 3 as closed follows the source and peer
comparisons. The two other states enter distinct resume panic helpers.

For each source relocation the verifier compares the signed displacement
to destination minus end of field. The prior link placed +135, +214 and
+220. The log gives all original relocation kinds (2 PC32, 4 PLT32,
9 GOTPCREL), linked source hex, hashes and freshly enumerated differences.
No byte patching or new normalization. The five predictions per copy use

- +14, the unique RELATIVE slot for its registered neighboring noop_clone,
  checked against its reverse LEA and three ret slots, extending the
  RE-002-i3929-p01-futures-noop-waker and RE-015 observations
- +60, the unique aligned .rodata table with all four local destinations
- +93, the sibling call above, including rejection of the other valid copy
- +172 and +187, unique RELATIVE slots for registered core panic routines
  with independently read panicking and completion messages.

The observed +166 and +181 LEAs converge on 0x6400a00 or 0x6409398.
Seven records resolve to the same Tokio unbounded.rs:167:47 location,
also the opening brace of recv in local Tokio 1.53.1. Their placement
remains ambiguous. The comparison leaves 16 bytes unresolved and claims
no raw-equal function. Earlier helper qualifications, including mismatched
recv_msg referents, remain partial. No exhaustive CFG, unwind equivalence,
private behavior or whole-node equivalence is asserted.

## Replay and checks

From repository root with Python 3.12, pyelftools, Capstone 5.0.7,
the installed Rust toolchain, FDE index and four cached crates listed in
offline.log. The verifier compiles in a temporary directory under work/.
Only the independent compiler runs. No captured executable is launched.

```sh
P=research/work-items/RE-002-node115-local23-pin-utils-proof
python3 "$P/verify.py" > work/local23-pin-utils.log &&
cmp "$P/offline.log" work/local23-pin-utils.log &&
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Base make doctor and make verify passed. An exploratory cargo rustc -p
futures-util with net-utils features rejected feature selection outside the
workspace. The replay uses locked Cargo tree and explicit rustc MIR builds.
Two runs must agree byte for byte. Each of ten individual displacement
bit flips must fail the address check even without the target hash guard.
Both crossed Rx placements must also fail. Integration suite deferred.
