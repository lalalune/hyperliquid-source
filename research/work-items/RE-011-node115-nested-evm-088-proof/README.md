# RE-011 #3918 · #115 EVM admission and allocation cleanup

Worker nested-evm-088 tested Linux x86-64 checkout
`35e1f98ed210f6f29a098700b47c42a10d8479a0` against `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet adds a verifier, compact stdout and checksums for one question.
Does the admitted 0x0809 path have a compiler-generated cleanup edge for
both allocation failures or only one, and can independent callbacks predict
the addresses used on that edge?

## Observations

The dependency-free child `src/node115-l1-block-number-precompile/admission/Cargo.toml`
provides `input_charge` to the parent's Rust callback. The offline build
checks the child depfile and the parent no-opt bitcode symbol string. The
optimized object has no such symbol. The parent is a reconstruction with
a retained callback pointer and representative context. Its machine code
contains the admission checks directly. This does not establish the original
crate layout or the precise inlining pass.

The #115 RELATIVE entry at 0x646e638 selects 0x38e3b40. The unsigned length
branch at +0x15 rejects lengths over 2000. The branch at +0x2e enters +0x57
when 1000 + 33 * length fits the limit. Both checks precede allocation.
At +0x6a and +0x81 the callback calls malloc. The first successful pointer
moves to RBX at +0x79. The null branches target +0x170 and +0x180.

The FDE at 0x121f9f0 points to LSDA 0x2d1288. All 20 bytes match the
compiler's exception table, ending at the next callback's LSDA. The decoded
call-site rows partition the 429 bytes into [0,384), [384,400), [400,429).
Only the middle row has a landing pad, offset 402 with action zero.
It contains the second handle_error call at +0x18a. The first at +0x17a
lies outside it. The pad saves RAX in R14, calls sdallocx with RBX, 32,
zero and passes R14 to _Unwind_Resume via the verified PLT jump slot.

**Inference.** If the second allocation error handler unwinds, cleanup
releases the first 32-byte buffer. No local cleanup is specified for the
first handler. This is a static exception edge. Whether the handler ever
unwinds in production remains unknown.

## Independent placement

The current fp-evm registration uses batch 1 body.bin. Its unlinked bytes
equal the rebuilt callback. The verifier ignores batch 1 operand_targets.
It checks three disjoint batch 2 dispatch entries, actual FDEs, body hashes
and all non-relocation bytes before using their named fields. For each
shared symbol it requires unanimous S = P + signed32(field) - A across
0x38df640, 0x38e3cf0 and 0x38e7c90, including repeated uses. Only legacy
Rust hash suffixes are stripped for symbol comparison. The predicted value
S + A - P is compared numerically at each fresh object relocation. No code
is patched. GOT RELATIVE destinations, indexed code starts, both vtable
drop edges and the named resume JUMP_SLOT provide secondary checks.

Coordinator candidate for existing `node115-evm-l1-block-number-38e3b40`:
385/429 raw equal, 10 GOTPCREL and one PLT32 account for 44/44 differing
bytes, zero unexplained. Separate candidate LSDA [0x2d1288,0x2d129c).
No new function membership, linked executable, helper body identity,
full CFI match or gate change. Symbol roles depend on the peer rebuilds.
The catalogue seed list is empty. Earlier parent replay already checked
GOT destinations and drop pointers. The new evidence is peer prediction
and the compiler-to-FDE cleanup binding.

## Offline checks

From the repository root with the #115 FDE index present, run

```sh
p=research/work-items/RE-011-node115-nested-evm-088-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/088replay.log
cmp "$p/offline.log" work/088replay.log
```

The verifier invokes the following build and records the compiler text in
hex, RELA fields, predicted operands, helper edges and LSDA in offline.log.

```sh
cargo +1.95.0 rustc -j2 --release --offline --locked --lib --crate-type cdylib --manifest-path src/node115-l1-block-number-precompile/Cargo.toml --target-dir work/088build -- -C save-temps
```

Both corrupt copies must fail at the intended check. One flips the resume
displacement low bit. The other changes the decoded landing offset from
402 to 403. Neither input is written back. No captured code was run.

`make doctor` passed (analysis ready, exact rebuild unavailable).
`make verify` timed out twice at verify_packets.py (60 and 300 second
shell limits) after artifact and import verification. No suite pass claimed.
LLVM 18 llvm-dis could not parse rustc LLVM 22 bitcode. The symbol test
uses literal name presence only. Cargo emitted dependency warnings.
