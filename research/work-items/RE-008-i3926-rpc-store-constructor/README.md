# RE-008 · RPC store construction and failure cleanup

[Consensus #3926](https://github.com/lalalune/hyperliquid-source/issues/3926)
asks for identity evidence through the full functions, including their
helper calls. This resolves the only unequal-length constructor candidate
in the consensus catalogue at `445788606acdc25deb1ca10172dce4d15f1293b4`.
It follows its store-allocation landing pads to two previously unregistered
[caller-only entries](../RE-008-node115-consensus-owned-inventory/candidates.tsv).

The target is Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends. No gate changes.
The capture is used only as data. The new probes and checks use the
repository's MIT license.

## Three complete functions

| Address | Role | Bytes | Raw equal | Equal outside fields | Fields | Placed |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x4faf560..0x4faf9c0` | Constructor | 1,120 | 965 | 960/960 | 40 | 1,120 |
| `0x4f2cf20..0x4f2d135` | Drop the profile | 533 | 477 | 469/469 | 16 | 533 |
| `0x4f34f60..0x4f350d1` | Drop the optional stream | 369 | 286 | 285/285 | 21 | 369 |

Only the constructor is credited to first-party consensus. The two
compiler-generated cleanup bodies are allocated to foundation as
`rust-core`, conservatively following the
[observer cleanup](../RE-001-node115-foundation-lock-observers/README.md).
They add 902 bytes to the dependency comparisons. Twenty other matches
check the call relationships and receive no additional registration.

## Where the seven bytes went

The [earlier probe](../RE-008-node115-rpc-constructor/README.md) at
`23a274f27931df0d37c4db185abd7e482714848d` has a 1,127-byte
`construct`. The archived object and comparison stay in their original
packet. Its `build.sh` stopped at the lock digest. The current lock adds
`tiny-keccak` and `crunchy` for a different feature. Neither is in the
resolved `channels` build. [build.py](build.py) pins inputs through
[inputs.sha256](inputs.sha256) and compiles the original Rust sources
and both original controls with the current locked dependencies.
The entire original 1,127-byte body reproduces before the comparison.

In [rpc.rs](rpc.rs) the transaction configuration starts in the
ordinary mode. Only its mode bit is then set. The transaction handle is
scoped inside construction of the store pair. The generic launch helper
boxes the future before passing it to a separate
[initialization and dispatch module](lu.rs). Keeping the unboxed
future until that boundary changes stack reuse. With eight codegen
units and ThinLTO this gives the following ordering in the object.

* The transaction pointer at stack offset 32 is available for reuse
  by the receiver. The two store handles occupy offsets 64 and 72.
  They remain in registers across launch. At `0x4faf870`,
  `4c 89 33 4c 89 63 08` returns those handles directly. The previous
  vector reload and store took eight bytes instead of seven.
* The pointer passed to the one-time initializer uses stack offset 24.
  The store at `0x4faf8ca` and address computation at `0x4faf8e4`
  each use a one-byte displacement. Offset 160 in the original build
  required four bytes twice.
* Equal length alone was insufficient. A 1,120-byte intermediate build
  differed in 60 fixed bytes. Initializing the mode separately and
  borrowing the timing state first in the worker aligned the ordering
  of the remaining stores. No instruction or register rewriting is used.

As in the [RPC store study](../RE-001-node115-rpc-store-update-dispatch/README.md),
both incoming calls (`0x2af1989`, `0x2cbd05e`) go through slot
`0x64e7488`. The two 80-byte configurations use limits of 100,000 and
modes one and zero. The channel label is `rpc update`, parameter 5,000.
The worker descriptor at `0x649fa68` records size 136, alignment 8,
drop `0x4f35760` and poll `0x4faf9c0`. The drop also occurs on the
unwind path of the worker allocation. The launch label is
`consensus rpc store`. Three source coordinates are explicit inputs
to staging. Rust generates the two lock Locations at
`node/src/consensus/rpc.rs` 101:37 and 102:50, and the initializer
Location at `base/src/lu.rs` 215:36. The compiler emits the strings and
records. The source line choices are not independent recovery of the
original source text.

## What is released

The first link uses the earlier typed RPC header, key and queue layouts
with the [shared message and observer fields](stores.rs). The receiver
and sender release the same two specializations through slots
`0x64e72e8` and `0x64e4ca8`. Moving the message and its other queue
user upstream changes two direct calls in each destructor into those
indirect calls. The 135- and 236-byte candidates become 137 and 238 bytes.

The [store cleanup](../RE-008-node115-rpc-store-cleanup/README.md)
calls the same profile destructor at offset 144 in both 824-byte
allocations. In the second link [inspect.rs](inspect.rs) expands the
local observer's cleanup while retaining a separate call for each
occupied table value. The two optional 176-byte streams are at offsets
`0x98` and `0x148` inside the local observer at +24. This explains
the two normal calls at `0x4f2cf7f` and `0x4f2cf8b` and the unwind
call at `0x4f2d0ff`. All three resolve to one 369-byte function in
both the target and the second probe. The profile walks 632-byte
buckets and releases a boxed callback last. The stream tests the
capacity niche with `31 c0 48 3b 07 0f 80` at `0x4f34f68`, flushes a
present writer, closes it, frees the path and releases registration.
The lazy file writer is included from the repository's
[actual Liner](../../../src/node115-base/src/liner.rs). No writer
is opened by the tests.

## Replaying the native controls

Three tests in the [original constructor study](../RE-001-node115-rpc-store-update-dispatch/README.md)
failed before this change. The common ELF reader requires immutable
bytes. Its caller gave it a mutable bytearray, so all 70 deliberate
changes stopped at the input type check, before their individual
instructions, relocations or frame records were examined. The local
image reader now freezes each mutation once and uses that snapshot for
the whole observation. The common parser, GNU and LLVM exports,
expected rejection reasons and all original result files stay unchanged.
The test also checks that later edits cannot affect a prior snapshot.

## Scope and controls

[The link checker](compare_link.py) uses [the target plan](targets.py)
and validates each compiler field against both linked images. Each
object field must be zero, four bytes, with addend −4. PC32, PLT32 and
GOTPCREL use `destination − field_address − 4`. It checks every
remaining byte, the linked function symbol or data role, dynamic
bindings, frame extent, CIE, personality, call-frame program and
exception routes. Across the two links 5,035 of 5,805 bytes are raw
equal. All 4,985 bytes outside 205 fields agree. Only the block tree
iterator at `0x52514e0` has four extra final no-ops in the frame
program. All 111 exception ranges agree. The three registered functions have
19, 8 and 7 ranges respectively.

The [tests](../../../tests/test_rpc_store_constructor_115.py) reject
a low-bit flip at every byte, changed relocation metadata, shifted and
unequal extents, and exchanging the initializer and launch landing
pads. Changing 5,000 to 4,999 changes only offset 466. Setting both
store modes to true changes 11 bytes. The [Rust checks](checks.rs)
use the same constructor, the system allocator, synthetic payloads
and local implementations at the external boundaries. They check
five injected unwinds and drop the worker unpolled, suspended or
after processing one queued update. These checks establish the
ownership implications of the model. Actual allocator unwind behavior
and the implementation of the external calls remain open.

The two links are separate. In the constructor link the profile
destructor is 282 bytes. Its 533-byte comparison and the optional
stream comparison come from the second link. In the latter, the
table's element helper is 144 bytes versus 188 in #115. The
[record](records.json) retains the boundary sizes, including the
worker poll, launch wrapper and channel constructor. No integrated
node, allocator, file contents, scheduling behavior or original
compiler partition is inferred. The next target is the worker poll at
`0x4faf9c0` using the same receiver and two store types.

## Replay

Use Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. Both probes use checked overflow, O3 and ThinLTO.
The second uses two codegen units and inlining thresholds 280 and 75
for ordinary and cold calls. No capture or shared library is executed.
Only the separate Rust test executable runs. Each repetition compiles
both probes afresh using the same vendored dependency build.

```sh
p=research/work-items/RE-008-i3926-rpc-store-constructor
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/verify.py" --twice
d=research/work-items/RE-001-node115-rpc-store-update-dispatch
python3 -B "$d/relations.py"
python3 -B "$d/verify.py" --controls
sha256sum -c "$d/MANIFEST.sha256"
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only \
  test_rpc_store_constructor_115.py test_node115_rpc_store_update_dispatch.py \
  test_loaded_row_cleanup_115.py
```

The generation command also used `--write`. [bodies.bin](bodies.bin)
retains complete unlinked compiler bodies. [offline.log](offline.log)
includes the original failure, both builds and the controls.
