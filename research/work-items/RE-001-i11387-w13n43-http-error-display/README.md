# RE-001 #11387 / #3929: HTTP error Display dispatch ownership

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: EVM JSON-RPC dependency/build provenance (shared HTTP library).
Baseline: `63c4b340ac7d6e071602066dd1d5c9be722e3109`.
Only this new packet is changed. The checkout was dirty with the earlier
untracked w11n43 packet; it and the existing branch were preserved. No fetch
was performed under the latest assignment. This uses the coordinator's retained
snapshot, not a claim about a newer remote main.

## Result and bounded question

The previously unregistered complete function at ELF VA `0x2e505e0..0x2e505f7`
is consistent with **http::Error's Display forwarding method**, rather than
Debug or Error::source. The ownership argument combines its actual dispatch,
seven target vtables, previously compiled Debug ownership records, the adjacent
`http::Error` Debug body using the same table, and the licensed HTTP source.
This resolves a method/ABI ownership gap in the unresolved RPC dependency
analysis. It does **not** resolve the exact HTTP crate version.

The independently authored Rust candidate reproduces the dispatch semantics
across all seven valid outer variants. Its complete compiled body is 23 bytes
but **does not match the target bytes**: it increments the payload pointer
earlier and loads the table through a GOT slot. The ordinary enum match model
also differs (relative lookup-table encoding). These are retained negative
comparisons, not masked matches. No registry, gate, or coverage credit is sought.

## Observations

`target.json` pins the full artifact digest, raw function bytes, actual decoded
FDE bytes and section offset, the seven ordered vtable pointers, eleven words
per vtable, callback body digests, and outer vtable references. The replay reads
R_X86_64_RELATIVE addends: on-disk pointer slots are zero before relocation.
An initial direct read of those zeros failed; it was not interpreted as a null
dispatch table. No captured executable is run.

The target reads a byte discriminant at offset zero, indexes the seven-pointer
table at `0x6453b60`, advances its first argument by one byte, loads vtable slot
`+0x20`, and tail-jumps. The formatter argument is untouched. The outer variants
are, in order: InvalidStatusCode, InvalidMethod, InvalidUri, InvalidUriParts,
InvalidHeaderName, InvalidHeaderValue and MaxSizeReached. The two URI payloads
have size/alignment 1/1; the other five are zero-sized with alignment 1.

The nearby complete Debug body at `0x2e50480` references the literal
`http::Error` and this same table. The selected existing Debug records identify
all seven inner types. Those precise records are copied into
`focused-inputs.json`; the replay checks their target addresses and body hashes.
The URI Display bodies have misleading generic ParseIntError aliases in the
existing registry. This packet leaves those records unchanged and uses the
independent Debug identities and the shared table, not those Display aliases.
The outer-reference list is a focused `.rela.dyn` observation, not a complete
call graph. No statement is made about all callers.

## Source and independent model

`upstream-error.rs.txt` is the unmodified licensed file from
`research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor/http-0.2.12/src/error.rs`.
Its MIT and Apache notices are retained. The excerpt provides the seven-variant
order and explicit Display/get_ref/source distinctions. It is supporting public
source, not proof that 0.2.12 is uniquely selected over other releases.

New Rust/Python is MIT. `probe.rs` builds compiler-generated trait tables from
seven independently defined test types. No target bytes or pointers are used
as source initializers. The explicit pointer-table implementation models the
observed two-byte outer layout using rustc 1.95.0; the tests check every valid
tag and every constructed payload pointer. `elf.py` reuses the MIT packet ELF
reader/FDE decoder from w12n43, without redoing that packet's target.

**Callback boundary:** inner formatters are test doubles, including the URI
formatters. Their strings, concrete TypeIds and complete vtable bodies are not
claimed equivalent to the target. The modeled contract is the selected inner
type/slot, payload pointer, unchanged formatter and direct tail transfer. The
small Capstone interpreter accepts only the instructions required by these
leaves; it is a bounded static check, not native target execution or a general
proof system. It resolves both target and candidate table/relocation operands;
there are no byte masks or transplanted instructions.

## Replay and controls

From the repository root, with the existing target and installed Python,
pyelftools, Capstone, binutils and rustc 1.95.0:

```sh
p=research/work-items/RE-001-i11387-w13n43-http-error-display
PYTHONDONTWRITEBYTECODE=1 python3 "$p/replay.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/isolation.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` requires no arguments. Scratch files stay inside this packet's
`.scratch` directory. `NODE115_ELF` optionally overrides the target location,
but the full SHA-256 check is mandatory. `isolation.py` copies only this packet
and the target into two distinct absolute paths under packet scratch, removes
the override, and runs the replay from each isolated root. It needs no historical
git objects, registry, original source tree, Cargo cache or network.

Positive controls check the actual FDE extent, complete raw target body, all
seven table routes, exact target callback digests and target Debug anchor.
Rust tests cover all outer tags, payload pointers, byte payload boundaries and
formatter-error propagation. Payloads 0..255 are values of the **test double**,
not a claim that every byte is a valid target InvalidUri discriminant. Invalid
outer tags are excluded as invalid Rust enum inputs; no invalid enum is built.

Three compiled discriminators reject Debug forwarding, payload offset +2, and
swapped status/method vtables. The swapped alternative has the same dispatch
instructions as the positive model: its rejection demonstrates that instructions
alone are insufficient. Static corruption controls reject a source-slot
substitution, incrementing the wrong argument, truncated body, wrong table
entry, wrong digest and wrong FDE extent. Logs retain full compiled bodies and
all outcomes. Only independently compiled test executables execute.

## Validation, negative results and limits

`offline.log` records the root replay; `isolation.log` contains two isolated
replays. `checks.log` records make doctor/verify and packet checks;
`reproduce.log` records make reproduce. All are offline observations.
No full make test was run, per the assignment's sharded-test instruction.

Exploratory natural-model compiles with PIC, dynamic-no-pic, opt-level 2 and
codegen-units 16 produced the relative-table form, not a match. The static model
also differed. An attempted LLVM option `-reltable-converter=false` was rejected
as unknown; it is not used in replay. `--emit=obj -o` with codegen-units 16 warned
that it reset to one unit; a subsequent out-dir build still differed. The replay
retains independently reproducible PIC/static natural-model negative bodies.

The original request's exact dependency version pin remains unresolved. This
packet establishes a bounded ownership and dispatch result, with an unmatched
compiled implementation and explicit callback/ABI closure gaps. It does not
establish whole-library equivalence, production error formatting or RPC runtime
behavior. Next: find a release-sensitive HTTP method whose complete compiled
body differs between licensed candidate versions; preserve this dispatch as
shared behavior rather than treating it as a version discriminator.

Final repository check: `make doctor verify` passed. The additional
`make catalogue-check` failed on the existing stale
`research/catalogue/byte-coverage.json`. No shared file had been edited, and no
catalogue regeneration was performed under the packet-only assignment. The
exact failure is retained in `checks.log`; it is not reported as a passing check.
