# RE-010 · #3912 · Action error Display at 0x46ef710

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7cdbbd6da`. Only independent Rust and static analysis ran.

## Which source layout reproduces all 418 arms?

The [instruction study](../action-wire-error-display-115/README.md)
identified 337 literal arms and 81 templates. [generate.py](generate.py)
specializes the existing action-wire message table to a typed enum.
Each Rust arm formats a literal or typed arguments. The generator never
reads machine code, jump destinations or relocation values. The match
uses numerical tag order. The compiler independently orders the blocks.

Using a reference directly for tags 238, 249, 260, 363 and 401 left
the generic reference spill at rsp+8 and produced 15,053 bytes. Binding
the copied string slice locally gives a two-word stack copy and moves
the spill to rsp. Keeping the order error before the narrower asset
in tags 200 and 392 with Rust layout reproduced the tail shared by 200
and 201. This reached 14,879 bytes with instruction ordering differences
on 14 arms. Binding the two references together in formatting order
reproduced both address calculations before the stores. Tags 235 and
391 reverse the field order for output. These are working layout choices.
The original type names, compiler partition and source syntax are unknown.

## Evidence

Change types: non-ui

Proof of change: [verify.py](verify.py) compares the full rustc STT_FUNC
to the #115 FDE 0x46ef710..0x46f312f. [Object bytes](rebuilt.hex)
agree at 12,499 of 14,879 positions. All 12,495 bytes outside 503 PC32
and 93 GOTPCREL four-byte displacements agree. Every addend is −4.
[records.json](records.json) preserves raw differences, object, source
and target hashes, symbol names, bindings and table offsets.

The independent decoder supplies the expected literal, template, constant,
formatter and writer addresses in arm order. The object must supply the
same literal, template and constant bytes. The 26 formatter symbols must
map one-to-one to the observed addresses. Seven pairs reuse a formatter
load. Tag 201 uses tag 200's second formatter and template. All four GOT
slots have the expected RELATIVE addends. Placing the fields reproduces
all 14,879 bytes. Separately, the object's 418 table relocations reproduce
all 1,672 bytes at 0x7d8c1c. The table and called functions receive no
additional window credit.

Test results: [Offline replay](validation.txt) covers two identical
objects, each extracted from the tested rlib, all 550 [writer cases](../RE-005-node115-action-error-arguments/rendered.tsv)
and 12,540 static emulator cases. The new action-wire test checks
the 97 argument sources. Controls include every target byte, every
binding shifted by one, each table slot and a truncated body.
[types.rs](types.rs) uses the existing record renderer for the nested
order, timestamp and Ethereum payloads. Its resolver is limited to the
recorded allocation. Formatter helper identity, arbitrary captured
pointers and the remaining component FDEs are outside the claim.

Reproduce with Python 3.12, pyelftools 0.33, GNU ar and Linux x86-64
rustc 1.95.0 (LLVM 22.1.2, edition 2021, opt-level 3, ThinLTO,
overflow checks on). Cargo uses the locked local action-wire graph.

```sh
d=research/work-items/RE-010-i3912-error-display-match
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml --test errors
```
