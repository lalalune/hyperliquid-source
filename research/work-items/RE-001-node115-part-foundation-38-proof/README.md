# RE-001 #3906 · foundation 38 · JSON string skipping

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Focused replay base a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277.

## Scope and observations

The standalone src/node115-json-string-scanner crate uses only std. Its lib.rs
has strict byte scanning, byte mode with lone surrogate preservation and a
UTF-8 wrapper tested in tests/utf8.rs. None can skip an isolated surrogate
without decoding it while leaving a raw control byte unconsumed. This adds
skip_string and tests/skip.rs, reusing hex4. Private parsers in global-constants
and node115-nonce-key-decode consume a control before rejection. Their caller
contracts and error visibility were not assessed or changed.

The two indirect calls at 0x5c52055 and 0x5c5227b use 0x64e1328.
R_X86_64_RELATIVE resolves it to the 315-byte FDE at 0x5c56dd0.
The verifier reads seven .eh_frame records and decodes all seven ranges.
It checks direct branch boundaries in the skip routine and resolves its
indirect dispatch through all 84 signed offsets at 0x946380.

* The skip path and strict 0x5c56b60 call 0x5c567c0. Its entry and scalar
  tail stop before bytes below 32. From 0x5c56eb7 a nonquote after the
  backslash test reaches code 16 at 0x5c56ee2 without a cursor store.
  Strict 0x5c56d11 increments and stores before code 16. A closing quote
  increments and stores on the skip path. Byte mode 0x5c56f10 uses the
  escape decoder at 0x5c55f50 and is excluded from this comparison.
* The skip path stores the cursor after the slash and then after its
  selector. Eight selectors return to scanning. Only lowercase u reaches
  0x5c571d0. Four available bytes advance the cursor before the sign test
  using tables at 0x9466d0 and 0x9464d0. A negative result gives code 12.
  Short input stores the end and gives code 4. Success branches at
  0x5c56e7c without inspecting the decoded unit.

## Interpretation and limits

I infer a no-output string skip after the opening quote, consistent with
RE-002-node115-serde-json-reader-link and its already compared ignore_str.
This independently checks the observable cursor contract against that body.
No new byte registration is proposed. The Rust loop is scalar. Valid initial
cursor is assumed. Native error construction, vectorized run equivalence,
caller integration and compiler identity remain outside this result.
The comparison derives expected stops from static paths and target tables.
Only independently written Rust runs. No captured instructions are executed.

## Evidence

Change types: non-ui

Test results: 10 tests passed on Linux AMD64, including 32 controls at 18
offsets. Initial make doctor and make verify passed on bba22bb63cb4b1e39516eee1911ce640fd55de4a
before Boat advanced main. The scanner tree was unchanged across that sync.
Focused checks from repository root follow.

```sh
p=research/work-items/RE-001-node115-part-foundation-38-proof
s=src/node115-json-string-scanner
cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/38target
rustfmt +1.95.0 --edition 2024 --check $s/lib.rs $s/tests/skip.rs $p/probe.rs
python3 $p/verify.py >work/38replay
diff -u $p/offline.log work/38replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

Proof of change: 3,328 Rust code/cursor results agree across all selector
bytes, each possible byte at four hex positions and all lone surrogate units.
Redirecting the LF escape to rejection in a private table copy produces
exactly one disagreement. No target file is modified.

Runtime logs: [static comparison and Rust probe](offline.log) and
[offline crate tests](tests.log). Python dependencies are Capstone 5.0.7
and pyelftools 0.32.
