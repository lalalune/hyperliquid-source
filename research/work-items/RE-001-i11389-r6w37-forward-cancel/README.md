# RE-001 / #11389 / #3929: raw-forward request cancellation

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: evm-rpc. Base snapshot: `28db14324bba70fec04fd2692ad2adbec7958044`.
All changes belong to this packet. No registry, coverage, pins or component gates change.

## Bounded question and new result

The exact focused records in `prior-records.json` preserve the unresolved
`node115-dcopy-16ba380` wrapper and its callback lead, without pinning a changing
shared catalogue. The wrapper previously borrowed the `eth_call` destructor
candidate, with two unequal references. Can a one-owned-argument handler without
extensions account for its actual callee and its server-release slot?

Yes, at the destructor boundary. Independently authored `forward` in
`request_future.rs`, compiled with rustc 1.95.0, matches the complete 311-byte
handler destructor at `[0x16b85b0,0x16b86e7)`. Its enclosing wrapper matches all
296 bytes at `[0x16ba380,0x16ba4a8)` outside actual compiler relocation fields.
The two formerly unresolved references now map to `forward` at `0x16b85b0`
and the server Arc slow-drop GOT slot at `0x64e21a0` (RELATIVE -> `0x16bc1a0`).
The latter is distinct from the simulation server slot `0x64e6eb8`.
These are new compiled comparisons, not reuse of the previous optional-quantity
serializer packet. The handler was absent from this snapshot's registered
windows; the wrapper was already registered, so these results add no coverage.

| Body | Full extent | Raw equal bytes | Equal unmasked bytes | Checked relocations |
| --- | ---: | ---: | ---: | ---: |
| Forward handler destructor | 311 | 279 | 279/279 | 8 |
| Request wrapper destructor | 296 | 242 | 240/240 | 14 |

Zero raw-equal bodies; two relocation-qualified bodies; zero unmatched bodies
in this selected pair. Only 22 compiler-emitted four-byte PC-relative operands
are normalized. Every normalized target destination is checked separately.
`compiled.bin` contains only freshly compiled Rust object bytes, never target
bytes substituted into a candidate. `records.json` retains the source-body
hashes, target-body hashes, complete FDE coordinates/hashes, actual compiler
relocations and expected target edges. `target.asm` is the raw static target
disassembly. `replay.log` and `rebuild.log` retain actual comparison output.

## Observations, ownership and interpretation

Addresses are linked ELF virtual addresses. The replay resolves file-backed
sections and parses the selected real FDEs via the unwind header, then checks
complete instruction decoding and internal jump destinations. FDEs alone do
not prove source boundaries; complete compiler-body comparison supplies the
additional boundary evidence here, including the cleanup tail after `ret`.

The handler reads state at +0x30. State 0 drops the parameters and server.
State 3 first drops the boxed future at +0x20/+0x28, clears its sole moved
argument flag +0x31, and drops parameters then server. Other states return.
The cleanup path also clears +0x31 and releases the parameters and server
before `_Unwind_Resume`. The source model reproduces these instructions without
manual assembly. The wrapper tests state +0x80 and calls this handler at +0x48;
on cancellation its remaining cleanup order is extensions then request id.

Ownership uses the existing raw-forward registration anchor from
`RE-011-evm-raw-forward-115`, independently rechecked against the target:
RELATIVE slot `0x6409150` selects destructor `0x16ba380` and slot `0x6409168`
selects poll `0x16b3dd0`. That prior packet establishes the
`eth_sendRawTransaction` registration route. This packet does not claim to
rediscover the registration. The new result is its complete handler-destructor
recovery and the compiled wrapper's two concrete reference bindings.

The one-owned-argument model, retained parameter ownership and server borrow
are supported by the byte comparison. The exact server type, decoded argument
representation and response type are not recovered. `Vec<u8>`, `Reply<4>`,
`Encoded` and `support::Server` are ABI fixtures. Their parse/call/encode
implementations are opaque stand-ins and their polls are not compared. In
particular, no forwarding, transaction processing, networking or signing is
implemented or performed here.

## Replay, raw input expectations and controls

Requirements: Python 3.12, pyelftools 0.33, capstone 5.0.7; target at
`artifacts/node/115/hl-node` under an ancestor of the packet. No historical Git
objects, changing shared crate or shared catalogue are replay inputs. The
six Rust/build inputs have exact local hashes in `records.json`; all retained
files have hashes in `MANIFEST.sha256`. Target identity is checked in full
before ELF parsing. The default replay requires no arguments and runs from
repository root or any other working directory:

```sh
p=research/work-items/RE-001-i11389-r6w37-forward-cancel
python3 "$p/replay.py"
python3 "$p/replay.py" --rebuild
rustc +1.95.0 --edition=2021 --test "$p/tests.rs" -o "$p/.build/tests"
"$p/.build/tests"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

`--rebuild` uses the pinned lockfile and `cargo --offline --locked`; the
allocator/support library is built in `.build/`. The model is compiled as a
library with 16 codegen units, `-O`, `overflow-checks=yes`, then linked with
ThinLTO. Actual post-LTO objects supply the candidates and relocations. The
linked executable is never run. `--record` is the explicit evidence-generation
mode, not the normal verification mode. `build.py` specifies exact commands.

Every replay rejects 658 controls: a flipped bit at each of the 607 target-body
byte positions (including all displacement bytes), short and overlong extents,
each omitted relocation, each altered expected destination, shifted body starts,
and a truncated full target identity. No mask is silently widened. Fresh rebuild
also checks source object bytes and relocation records exactly. Nine Rust tests
exercise unpolled, rejected, pending, repeated-pending, completed, shared-server,
unwind cleanup, wrapper pending cancellation and wrapper unpolled cleanup.
These execute the independent model, not captured code, and are not runtime
differential tests of the target. The target-grounded support is the complete
static code/edge comparison, including the state predicates and cleanup paths.

Isolated path checks copy only this packet (excluding `.build` and pycache)
and the necessary target input into two different absolute roots under this
packet's ignored `.build/`. They run `replay.py --rebuild` with each copied root
as the working directory. `isolated-a.log` and `isolated-b.log` retain the results.
This checks that no historical objects, shared source tree or original absolute
source location is required.

## Evidence and limits

Change types: non-ui.
Proof of change: the old focused record leaves the handler/server referents
unresolved; the new independently compiled handler and wrapper bind every edge.
Test results: `tests.log`, `replay.log`, `rebuild.log`, the two isolated replay
logs, and `doctor-verify.log` record offline validation. No hosted CI claimed.
Runtime logs: only offline reconstruction tests and static comparisons above;
no captured node or visor execution.

Helper and indirect-call closure remains incomplete: this packet binds direct
calls/GOT slots but does not recover the server's slow-drop implementation,
allocator implementation, extension table destructor, dynamic future destructor
or poll, unwind metadata equivalence, forwarding poll or encoding semantics.
The support fixture is not a reconstruction of the real server. The compiler
partitioning is a successful candidate configuration, not proof of original
whole-node flags. No full-ELF equivalence, integration completion or new
component coverage is claimed. Next bounded question: validate the server
slow-drop referent's owned fields without broadening into transport behavior.

New code is MIT. The generic `respond` model, wrapper fixture types and allocator
build pins are adapted from repository MIT sources in
`src/evm-rpc/src/request_future.rs` and
`RE-011-node115-evm-rpc-identity-batch-{4,6}` at the base snapshot. Only focused
local copies are needed. No unlicensed inferred source was copied.
