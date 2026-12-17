# RE-006 #3915 · Four service vtables inside an orderbook bracket

Target Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `92d7e87d6f`. Static ELF VAs. The
[residual ledger S3](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
labels unwind indices 41706–41709 first-party orderbook by neighboring
registrations. Can this bracket support a first-party denominator?

## Evidence

Each complete FDE below loads a .data.rel.ro vtable into RDX. Each table
points back to that same FDE at +40 through an R_X86_64_RELATIVE entry.
An independent LEA references each table outside the four functions.

| FDE | Bytes | Table | Size / alignment | +32 call | Other LEA |
|---|---:|---|---|---|---|
| 0x2e332d0 | 13 | 0x6451398 | 0 / 1 | 0x2e4c7d0 | 0x2cf9f0d |
| 0x2e332e0 | 104 | 0x6451368 | 32 / 8 | 0x2e4c690 | 0x2dd6b16 |
| 0x2e33350 | 13 | 0x64513c8 | 0 / 1 | 0x2e4c9c0 | 0x2a8e151 |
| 0x2e33360 | 172 | 0x64513f8 | 40 / 8 | 0x2e4c860 | 0x2dd6b97 |

The zero-sized pair is distinguishable by HTTP status even though both
return data pointer 1. The 0x2e4c7d0 service returns table 0x6452588.
Its poll method 0x2cf10a0 writes 405 at 0x2cf1103 and loads the Location
for axum/src/routing/method_routing.rs line 717 column 62 at 0x2cf113e.
The other service writes 404 at 0x2e4ca3b and returns table 0x6452568.
0x2e35cef calls 0x2a8e0d0 and both caller and callee reference the 404
service table. The two +32 methods already have Tower MapFuture
comparisons in RE-002-node115-thinlto-external-slots-link and
RE-002-i3929-http-crypto-vendor-wave1. Those are context only. The new
checks derive the table identities directly from #115 and the status paths.

The sized pair has non-null destructor entries, a shared three-byte ready
method at 0x2e4c680 and distinct call methods. The 32-byte clone and call
both call 0x2e067c0. Cleanup agrees with the separate constructors at
0x2dd6ae0 and 0x2dd6b50, respectively calling 0x2df56f0 and 0x2df3380.

## Scope of the inference

The four tables fit boxed service cloning. Exclude the two fallback clones
from first-party orderbook attribution. The two sized cases remain leads
for service machinery, with concrete payloads and handler ownership open.
Do not promote them to either a proven dependency or a first-party
denominator. No changes to the historical ledger, progress or identity gate.

The independent Rust witness models only the three method slots and the
clone operation. Status tags select the two distinct zero-sized services.
The ready and call implementations are discriminators for structural
testing. They do not reconstruct the HTTP stack. The verifier checks each
source table's header and absolute method relocations and follows the
duplicate method's PC32 reference back to the same table. Both 13-byte
sections match 9/13 bytes raw, 9/9 outside the sole +3 PC32 with addend -4.
Their separate vtable bindings are retained. The original operands stay
zero. Both comparisons belong to vendored-crates. Zero orderbook bytes.

The structural models of the 32- and 40-byte payloads produce 156 and 186
bytes, respectively. Neither is compared for credit. The next question is
which concrete router states produce these layouts and their clone paths.

## Reproduction

Python 3.12.3, pyelftools 0.33, GNU c++filt 2.42, Rust 1.95.0. From the
repository root run the following commands. The verifier uses two fresh
Cargo target directories with release overflow checks, one codegen unit,
--emit=obj, relocation-model=pie and symbol-mangling-version=v0. Only
unlinked ZST sections are saved in bodies.bin. records.json retains their
raw differences and both negative extent results. The 13 controls change
two opcodes, four back edges, four return references, the status pairing
and both status stores. No captured program executes.

```sh
p=research/work-items/RE-006-i3915-service-bracket
python3 "$p/verify.py"
CARGO_TARGET_DIR="$PWD/work/service-test" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
