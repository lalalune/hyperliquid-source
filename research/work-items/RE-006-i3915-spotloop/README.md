# RE-006 #3915 · What gets dropped on the spot maker path?

Orderbook, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting source `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static ELF virtual addresses and offline interpretation only. Source MIT.

## Evidence

Both 15,921-byte spot insertions pass RSP+0xb00 to the same drop at
0x5909953 and 0x59116b3. Each follows a landing pad at site minus 11.
At 0x594aac0..0x594ab83 the callee skips the first release for
word +0x288 equal to 0x800000000000001b. It also skips nonpositive
signed words. A positive capacity releases the pointer at +0x290
with that byte size. A dword 2 at +0 ends the operation. Otherwise the
first side releases signed-positive row capacities at +0xc0 then
+0x60, with the second conditional on dword +0x38 differing from 2.
The second side repeats these tests 0x128 bytes later. Each row takes
32 bytes. The last release is a tail jump. The
[previous fill comparison](../RE-006-i3915-book-event-release/) places
the same four row releases in 0x5b13310. Its four operand sites
independently establish allocator slot 0x64df4a0, a relative relocation
to 0x635de30. The attached [record](release.json) retains the call
bytes, frame, offset lists, placed bytes and unplaced object digest.

## Reconstruction

[release.rs](release.rs) uses an optional 648-byte payload and an
optional rejection with a string-owning variant and 26 scalar variants.
This layout explains the 0x1b niche. Within the payload, the model
uses two 296-byte regions starting at +56, with two optional vectors
per region. This is an ownership model. The participant data themselves
begin earlier in the fill. The variant names, field grouping, variant
ordering, inactive bytes and meanings of other fields are unproved.
The model uses the MIT allocator ABI from RE-010-i3919-exchange-l1map-try-collect-outlined.
Its symbols stay unresolved. Only the test configuration uses the
host allocator and is run. No captured ELF is executed.

Two clean ThinLTO builds with one codegen unit yield identical complete
195-byte STT_FUNC sections and RELAs. With 16 units this becomes 232
bytes, retained in the record. The one-unit candidate is 180/195 raw
and 195/195 after applying the five actual R_X86_64_GOTPCREL fields,
S+A-P with A=-4. No masks remain. The CIE and placed unwind instructions
agree, allowing up to four zero bytes of final FDE alignment. No LSDA
at this callee. One previously unregistered rust-core drop, no
first-party or acceptance gate credit. This does not establish unwind
behavior in either caller or whole-engine equivalence.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.32, Capstone 5.0.7, rustc 1.95.0 and LLVM 22.1.2, run the commands
below. The verifier uses rustc directly with edition 2024, staticlib,
opt-level 3, overflow checks, ThinLTO, PIE and saved objects.
No Cargo dependencies for this comparison.

    p=research/work-items/RE-006-i3915-spotloop
    mkdir -p work/spotloop
    rustc +1.95.0 --edition 2024 --test "$p/release.rs" -o work/spotloop/drop-test
    work/spotloop/drop-test
    python3 -B "$p/check_release.py" > work/spotloop/check.log
    diff -u "$p/release.log" work/spotloop/check.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Initial recording adds --write. [tests.log](tests.log) covers 580 host
ownership combinations. [release.log](release.log) records 2,160
synthetic field combinations run against both the placed Rust bytes and
the authenticated function in tools/x86_115.py. Only allocator arguments
are observed. An independent ordered list verifies 2,112 calls per body,
all 49 instructions are visited, and all nine jump inversions are detected.
The verifier rejects a bit flip in turn at every input byte, 15 relocation
edits, one removal, a shifted allocator slot and truncation. A next
question is how the enclosing sweep owns these fills while traversing
the deferred maker and cancellation queues.
