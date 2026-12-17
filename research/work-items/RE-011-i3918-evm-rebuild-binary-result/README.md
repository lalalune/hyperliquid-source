# RE-011 #3918: concrete binary read-precompile result serialization

Component: evm. Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `19f304b5c30b99bde3f3757cc1a722b507d76ff5`.
Independently authored MIT Rust; static inspection only; no gate changes.

## Gap closed and overlap

The preceding result-envelope and bytes-adapter increments compared helper
boundaries using marker stubs. `append_binary_result` in the registered
`src/node115-read-precompile-result/src/envelope.rs` now supplies concrete
unsigned gas and binary payload encodings, producing the complete normal
binary-mode result into a caller-owned Vec. It appends rather than replacing
existing data and supports either array or map fields in the successful variant.

Inspected origin/main `a9c19473e` via fetch, ls-tree and git diff; it already contains the
prior envelope packet but not the bytes-adapter increment. No equivalent
concrete result implementation was present. Consulted components.json, the
empty inferred seed catalogue, the previous two packets, evm-call-outcome-codec-115,
dex-registry-entry-stages-115, and the family3 hex/string evidence. Existing
header/gas helper observations are reused, not credited as new discoveries.
Shared helpers, other crates, registries and prior evidence are unchanged.

## Observations and interpretation

All addresses are original ELF virtual addresses. replay.py authenticates the
full capture, resolves FDE extents, linearly decodes each body and checks local
direct branch destinations. report.json records body hashes and all call sites;
observations.txt retains bounded raw instruction excerpts. Complete ranges:

| Role | FDE range | Instructions reached in positive cases |
| --- | --- | --- |
| Result envelope | 0x5af5570–0x5af5af6 | 337/351 |
| Bytes adapter | 0x531cd60–0x531ceab | 55/95 |
| Gas unsigned writer | 0x57cfd20–0x57d00a5 | 240/240 |
| Binary header writer | 0x57cf350–0x57cf4ad | 92/92 |
| Marker normalizer | 0x57d0b20–0x57d0b6e | 6/26 |

The checked direct edges are envelope→gas at 0x5af575e,
envelope→bytes at 0x5af57cb, bytes→header at 0x531cdea,
and header→marker at 0x57cf37e. These are selected, instruction-boundary-validated
xrefs, not an exhaustive caller census. The envelope jump table at 0x93d260
and its four relative arms are retained in report.json.

Observed gas boundaries: positive fixint below 128; markers cc/cd/ce/cf with
1/2/4/8 big-endian bytes thereafter. Binary length below 256 uses c4 plus one
byte, below 65536 uses c5 plus two big-endian bytes, otherwise c6 plus four.
The adapter truncates the header argument to u32 but copies the full input
length. No additional payload length prefix or byte-array element serialization
occurs. Unit variants remain bare fixstrings. The successful variant is the
one-entry map with key Ok, containing gas_used then bytes; field keys appear
only with struct-as-map enabled.

The header and gas writer return status 2 on these normal Vec-backed paths.
The envelope stores only result tag 0x8000000000000004; the replay checks that
the other two result words retain their initialized a5 bytes. Native result
padding and Rust ABI are not exposed by the safe API. Names and Rust types
are recovered interpretations of the observed control/data flow.

## Independent comparison and controls

The existing envelope/adapter instruction interpreter is composed with the
existing entry-stage interpreter for gas, header and marker bodies. Child
interpreters share synthetic memory but use disjoint scratch stacks. Arguments
and result records cross the actual call boundaries; no gas/header marker stubs
remain. Only reserve (0x5963a10) and memcpy are modeled on this path. Reserve
checks the actual pointer, length, requested space, alignment and element size,
then uses max(2*capacity, length+additional, 8). Copy checks source/destination
and transfers the requested bytes. The relocation at 0x64df508 is checked as
R_X86_64_GLOB_DAT (6), symbol memcpy, addend zero. These modeled primitives
are assumptions, not native allocator/libc reconstruction claims.

All 1,856 positive cases compare actual compiled Rust with interpreted original
output bytes and final capacity, including a preserved 0/3-byte prefix, all
four variants, both field layouts, gas boundaries through u64::MAX, payload
lengths 0/1/31/32/255/256/65535/65536/65537, and targeted capacity cutoffs.
Every instruction in both the gas writer and binary-header writer is reached.
The marker normalizer is exercised only for the binary markers c4/c5/c6.
The small selected-cases.json retains output hashes and prefixes; complete
transient output is regenerated under work/ and has the digest in report.json.

Two independently compiled optimized rlibs have equal hashes. Rustc records
its working directory in archive metadata. A second checkout reproduced all
1,856 outputs but gave a different archive hash when compiled from the repo
root. Each rlib build now runs in its own source directory, so the existing
/recovered path remap also covers the compiler working directory. Five wrong Rust variants must disagree: gas fixint
cutoff, binary-length cutoff, gas byte order, c5 marker, and omitted payload.
An in-memory target mutation changes the binary-header cutoff 256→257 with
the digest guard deliberately bypassed only for that scratch image; the
comparison detects it. No tracked target bytes are modified. No normalizations
or raw target/source byte identity are claimed.

## Reproduce and verification

Run from repository root on Linux with Python 3.12, Capstone 5.0.7, pyelftools,
and rustc 1.95.0 (59807616e 2026-04-14), entirely offline:

```sh
p=research/work-items/RE-011-i3918-evm-rebuild-binary-result
mkdir -p work/worker34
python3 -B "$p/replay.py" > work/worker34/binary-report.json
cmp "$p/report.json" work/worker34/binary-report.json
cmp "$p/observations.txt" work/worker34/binary-result/observations.txt
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-read-precompile-result/Cargo.toml --target-dir work/worker34/cargo
cargo fmt --manifest-path src/node115-read-precompile-result/Cargo.toml -- --check
python3 -m unittest tests.test_evm_call_outcome_codec_115
```

The no-argument replay writes only ignored work/, never tracked files. It
compiles the current crate and independent probe twice plus five scratch
mutants, executes only this newly authored Rust, and prints its report.
The existing 27 oracle tests, five debug and five release crate tests,
formatting, prior envelope replay (2,112 cases), prior adapter replay (2,280
cases), make doctor verify and make reproduce passed. validation.json records
commands and observed summaries; provenance.json pins interpreter and source
inputs. Full suite/catalogue review remains with the coordinator.

## Remaining gaps

This closes the concrete successful binary-mode encoding path, not the complete
serializer family or EVM component. Human-readable hex/string formatting,
invalid native tags/flags, >4-GiB payload allocations, allocator failure,
unwind cleanup, native layout, compiler byte identity, and whole-ELF identity
remain unqualified. The earlier helper-failure controls remain relevant to the
abstract adapters; this concrete Vec-backed path has no recoverable helper
error arm. No full-scope acceptance claim is requested. Next question: close
the human-readable formatter/string dependency with the same joined comparison.
