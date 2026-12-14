# RE-010 · MultiSig reduction classifier

Component `action-dispatch`, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the crate's typed predicate reproduce the whole classifier, including
the Order loop and all 92 destinations? The source is unchanged from the
[admission probe](../RE-010-node115-dispatch-admission/typed.rs).
Input hashes and the compiler version are in `records.json`.

## Static evidence

Addresses are linked VAs in `artifacts/node/115/hl-node`. At 0x2c127af the
MultiSig wrapper calls through 0x64e7a78 to 0x36c30f0. The complete FDE
ends at 0x36c3175. Capstone decodes 37 instructions including alignment.
The PC32 field at +24 resolves to 0x79afb0. Each of the 92 signed cells
and its Rust object relocation land at the same instruction boundary.
Index 52 reloads the inner action from +0x20 and repeats. Index 14
tests the count, sets AL for the empty case and scans rows of 56 bytes.
Index 2 advances the pointer by eight before the indirect tail jump.
Its GOTPCREL field at +86 addresses 0x64e8e28, bound to 0x41d5cb0 by
R_X86_64_RELATIVE. The prior [batch probe and traces](../RE-010-node115-reduction-classifier/)
cover that callee separately, including the disposal of error 0x158.
The crate uses a boolean short circuit on that path.

## Comparison and limits

The default comparison still produces the earlier 138 bytes, checked
against the saved object slice. Two fresh rustc 1.95.0 builds with the
additional passes in `records.json` produce identical 133-byte functions
and tables. The comparison runs loop strength reduction and CodeGenPrepare
before early common subexpression elimination and disables later duplicate
runs of the first two passes. This arrangement preserves the count test
and SETE in the loop header. The original compiler pipeline is unknown.

125/133 bytes are equal in the raw comparison, 125/125 outside the two
four-byte operands. Only those ELF relocations are masked. The verifier
checks the resolved addresses independently and rejects one bit flip at
each byte of code, the table and both relative addends. The 368 table bytes
are excluded from the function total. No IR or machine code is patched.
This result covers the classifier on the projected in-memory action enum.
The enclosing MultiSig body, downstream selection and whole-ELF layout
remain separate work. No node artifact was executed.

## Replay

`comparison.log` captures the static comparison. `validation.log` includes
the offline test summaries, trace and catalogue checks.

```sh
e=research/work-items/RE-010-node115-classifier-body
python3 -B "$e/verify.py"
for suite in reduction integration handler_admission; do
  filter=
  if [ "$suite" != reduction ]; then filter=classifier; fi
  cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test "$suite" $filter
done
python3 -B -m unittest tests.test_action_dispatch_reduction_115 tests.test_action_dispatch_closure_115 -v
make reproduce
make catalogue
python3 -B -m unittest tests.test_node115_catalogue.CatalogueTests.test_dependency_bytes_do_not_count_as_first_party tests.test_first_party_byte_census_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
