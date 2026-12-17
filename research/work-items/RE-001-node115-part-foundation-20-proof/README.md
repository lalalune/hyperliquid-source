# RE-001 #3906 foundation-20 | GNU alternate debug object selection

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fb902e17b6a05d0b0f6a9669987d044804705360. Linked ELF VAs. MIT.

## Question and scope

What bytes does the caller compare with the build ID of an opened candidate?
RE-002-elf-build-id-115 describes the comparison without deriving the right
operand from the alternate link. The current catalogue already credits
node115-std-5c948e0 with 402/402 raw equal bytes. No new byte claim.
The dependency-free lib.rs scans notes, probe.rs is a std harness, and
node115.rs and target_vectors.rs exercise the scanner. None implements
alternate link parsing. The earlier packet pins lib.rs (an initial in-place
extension failed make verify and was reverted). The new no_std altlink
crate uses only the existing parser by local path. Its Rust was authored
from static observations, without copying target code.

## Observations

offline.txt contains raw instruction bytes, FDE bounds and tests. The
verifier reads pcrel signed 32-bit FDE starts and ranges, checks complete
unmasked body hashes and decodes in x86-64 mode. The caller at 0x5c83460
compares against 0x4506a0 and 0x452190 (16 bytes then k and zeros).
R12 gets section size N at 0x5c836dc. Zero size and exhausted search both
go to 0x5c83dea. Starting at zero, RAX stops at the first zero byte at
index i. At 0x5c839b0 the stores to frame offsets -0x128, -0x120 and
-0x48 save N + ~i, base + i + 1 and i. The direct call at 0x5c83ea9
targets 0x5c948e0. Null RAX or N + ~RDX unequal to i goes to 0x5c83eda.
The bcmp import at 0x64df9f8 receives RAX, the saved suffix pointer and
saved length. Zero result branches to 0x5c83f1e.

Nine instructions individually dominate that block by entry reachability
with each removed. Calls fall through, the post-pop indirect tail jump at
0x5c83765 exits, and no exception edges are modeled.

## Inference and limits

Since ~i equals -1-i modulo 2^64, the expected ID comprises all N-i-1
bytes after the separator. With valid slices the second complement check
requires exactly that descriptor length. Embedded and trailing zeros count.
The comparison distinguishes absent from present-empty. This says nothing
about whether an empty name or ID reaches an opened file. Section selection,
path construction, filesystem access, object construction, cleanup, native
ABI and whole-caller equivalence remain outside the API. Next trace the
path branches joining at 0x5c83dde. No gate, registration or new compiler
identity is proposed.

## Evidence

Change types: non-ui

Test results: Linux AMD64, make doctor and make verify passed after restoration.
Replay from repository root with the pinned offline capture present.

```sh
p=research/work-items/RE-001-node115-part-foundation-20-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

Proof of change: The verifier runs both Cargo test targets including the
capture test. A synthetic alternate link uses the independent file span
0x32c..0x340 as expected ID. The real section table and a rebased copy
both pass. Single-bit changes at every descriptor position, all shorter
lengths, a longer matching prefix and a type change fail. Synthetic cases
also exercise missing separators and first-note precedence.

Runtime logs: offline.txt records exact Cargo commands and output with blank
lines omitted. Only independent Rust ran. The comparison is against static
branch semantics and authenticated data, without executing node code.
