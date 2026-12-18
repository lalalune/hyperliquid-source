# RE-002 #3929: Hyper fork caller to HeaderMap ownership cleanup

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: build provenance / private fork dependencies (RR02).
Base checkout: `120f09890`. Independent MIT Rust probe; no captured execution.
No registry, source implementation, imported evidence or acceptance gate changes.

## Missing proof and overlap

The [HTTP fields packet](../RE-002-node115-tokio-http-fields/) already compares
HeaderMap `0x14d56d0` and its vector/elements helpers. The
[reserve packet](../RE-002-node115-deps-wave-http/) already compares the vector
at `0x153dd50`. These are **not new function coverage**. Those packets leave
original cross-packet caller ownership unproven. This packet binds a specific
private Hyper-fork caller to that cleanup, follows its concrete Bucket helper,
and rebuilds the four-function ownership model with a competing index layout.
No prior README or replay contained the caller at `0x14cfa80` in the inspected
checkout. The catalogue seed digest is checked, but seeds do not establish bounds.

## Evidence

All addresses are original ELF VAs; `observations.json` includes file offsets,
full selected body bytes, disassembly, hashes, FDE ends and relocation records.
The caller's actual FDE is `[0x14cfa80,0x14d00dc)`. Complete linear decoding
checks instruction boundaries and every local direct branch destination. At
`0x14cfc93`, `e8 38 5a 00 00` calls `0x14d56d0`. In that same FDE,
`0x14d001d` loads Location `0x63fa5f0`, whose relocated filename is
`z_forks/hyper-fork/src/proto/h1/dispatch.rs`, line 619, column 29.
This supplies a concrete fork-source witness and direct dependency edge;
it is not a claim that the panic branch executes on every cleanup path.

| Candidate role | FDE start | Length | Matching unmasked bytes |
| --- | --- | ---: | ---: |
| HeaderMap ownership drop | `0x14d56d0` | 318 | 278 |
| Entries slice drop | `0x153dd50` | 180 | 164 |
| Bucket drop | `0x15398f0` | 102 | 94 |
| Extra entries drop | `0x14d3d50` | 205 | 189 |

The four-byte index candidate matches 725/725 non-relocation positions across
805 bytes. Raw object equality is 737/805. All twenty four-byte relocation
fields are checked against concrete target destinations, not ignored as wildcard
addresses. Only emitted PLT32/GOTPCREL operands with addend -4 are normalized.
The named `_Unwind_Resume` dynamic relocation is checked through the PLT stub.
Allocator and cleanup-panic labels are ABI candidates bound to recorded GOT
slots; their FDE bounds and body hashes are saved, not reimplemented here.
Indirect Bytes vtable calls are present in the matched bodies but their possible
runtime vtables are not closed by this experiment.

## Independent compiler comparison

`model.rs` models the observed ownership layout and uses existing licensed
http 0.2.12 HeaderName/HeaderValue, bytes 1.10.1, fnv 1.0.7 and itoa 1.0.19.
It does not copy private-fork code. The manual Raw/Entries adapters make the
104-byte Bucket allocation and the separate slice destructor explicit.
Danger/mask fields are opaque storage; no behavior is inferred for them.
The probe has no constructors and must not be executed on invented objects.

`replay.py` compiles vendored sources directly with rustc, offline, one job at
a time. No dependency resolver or Cargo.lock is needed for this bounded probe:
all paths, tree hashes, entry hashes and editions are retained in the report.
The pinned compiler is rustc 1.95.0 (59807616e 2026-04-14). Exact flags are in
`build`: optimization 3, checked overflow, ThinLTO, inline threshold 300 and
tail duplication size 0 for the model. These are reproduction choices, not
recovered production flags. Two fresh builds must yield identical selected
object bodies and relocation records. Build products remain under ignored work/.

The negative compiler candidate changes only index entries from `[u16; 2]` to
`[u16; 1]`. Its 318-byte map destructor fails at 55 unmasked positions; the
three other bodies continue to match, isolating the discriminating layout.
This rejects a two-byte index ownership hypothesis, **not a named http release**.
Neither this match nor a fork pathname proves exact private source revision.
Static count examples 0, 1, 2 and 32768 record allocation scaling only; they
are not executed allocation or behavior tests.

All 725 single-bit mutations outside relocation fields must fail comparison;
all 80 mutations inside those fields must fail destination binding. Truncating
or extending each body rejects eight boundary controls. Target digest, exact
FDE extents and complete decoding are mandatory before comparison.

## Replay and verification

From repository root, with Python 3, pyelftools and Capstone installed:

```sh
python3 research/work-items/RE-002-i3929-forks-ownership-header-map-drop/replay.py
```

No arguments, network, target execution or working-directory-dependent snapshots
are used. Replay rebuilds both positive probes and the negative, and requires
exact agreement with committed `observations.json`. The report includes tool
versions; the script resolves all repository paths from its own location.

`verification.txt` records the final command outcomes. Coordinator owns the
full test suite and catalogue regeneration. No full dependency identity or
whole-node equivalence is claimed. Remaining questions: actual private Hyper
revision, other callers and map methods, original compiler/linker choices,
allocator implementation closure and live HeaderValue vtable ownership.
