# RE-012 #11358: how #115 reads an Exchange value that is not a complete record

- Component ID: ABCI state (`src/node115-abci/src/state/state_file.rs`),
  issue #11358, remaining-work step "Read a #115 state file into that
  structure".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the interpreted outcomes listed in
  [`records.tsv`](records.tsv); inference where marked.
- Scope: what #115's Exchange record reader `0x32caf70` does with each
  MessagePack marker family when the value is not a complete Exchange, and
  what the Locus reader `0x332c430` does with the same values as the first
  element of an Exchange array or as the value of the `locus` key. Excluded:
  the elements after the first of an Exchange array (the inline sequence path
  of `0x32caf70`), an array longer than 59 elements, and the formatted text of
  the errors (only templates, arguments and `expected` strings were read).

Follows [`RE-012-i11358-state-file-gas-auctions`](../RE-012-i11358-state-file-gas-auctions/README.md).
Static only: the target was not executed. No #115 state file was used (a real
one needs a paid dataset sync, which is not authorized).

## Observed in the target

1. The root visitor calls `0x32caf70` twice (`0x3266b02` map root,
   `0x3266e6b` array root), each after `xorl %edx, %edx`.
   `functions.tsv` of `RE-001-node115-decoder-type-names` names `0x32caf70`
   (`..0x32d0916`) and `0x2fe66b0` (`..0x2fea346`) `struct Exchange with 59
   elements`.
2. `0x32caf70` reads the marker itself. A map goes to the map reader
   `0x2fd7260` (`0x32cb0dc`), an array is read inline (its first element by
   `0x332c430`, `0x32cb193`, with `edx = 0`), and a bin with `dl == 0`
   (`testb %dl, %dl` at `0x32cb70b`) goes to `0x2fe66b0` (`0x32cb73a`) with a
   `{ptr, end, 0}` byte cursor. With the callers' `edx = 0` every bin takes
   that path.
3. `0x2fe66b0` is `visit_seq` over the bytes: with no byte it returns
   `invalid_length(0, "struct Exchange with 59 elements")` (`xorl %esi, %esi`,
   `0x2fe6733`; the expected `&str` at `0x6464800`); otherwise it calls
   `0x3c2e7e0` with the first byte, which has no branch: it formats
   `invalid type: {Unsigned(byte)}, expected {Locus}` and returns Err (2).
   The whole bin body is consumed and no depth level is charged.
4. Interpreting `0x32caf70` on 63 values in three positions (189 runs, depth
   budget 0x1f as after the root map), every one an error:
   - map: the map reader runs (`missing field locus` for an empty map); array:
     `invalid length 0, expected struct Exchange with 59 elements` when empty,
     else the first element goes to `0x332c430`. Both charge one depth level.
   - bin: as in 3 (`struct Locus`); for Locus the same with `struct Locus with
     16 elements` (`0x6464530`) and `struct Context` (`0x7c8112`, its first
     field `ctx`).
   - nil `Unit`, booleans `Bool`, positive fixint and `cc..cf` integers `Unsigned`,
     negative fixint and `d0..d3` `Signed`, float
     32 widened by `cvtss2sd` and float 64 `Float`, strings `Str` (valid
     UTF-8), each `invalid type` against `struct Exchange` (`0x7ba80b`) or
     `struct Locus` (`0x7ba25b`).
   - invalid UTF-8 strings: rmp_serde error tag 7 with `valid_up_to` and
     `error_len` (`Some(n)` as `1 | n << 8`; for `None` only the low byte is
     defined), as the root reader does.
   - ext 8/16/32 and fixext: `invalid type` `NewtypeStruct` after reading
     only the marker and the length (not the type byte or data); a cut ext
     length is an end-of-input error whose first word is `1 | marker << 8 |
     (marker - 0xc0) << 16`; `c1` is `0xc102`; cut markers, lengths and bodies
     are the prefix reader's errors.
   - The `locus` key and the first array element give the same outcomes.

## Inferred

- `0x2fe66b0` and `0x3c2e7e0` are serde's `visit_seq` over a bytes
  `SeqDeserializer` (the `edx` flag selects it), so no bin is ever an
  Exchange or a Locus.
- The display text of `Unexpected` (e.g. "integer `5`", "unit value",
  "newtype struct") follows serde's formatting; the formatter was stubbed.

## Not recovered

The inline array path of `0x32caf70` past element 0 (it needs a complete
Locus), the check after the 59th element (`0x32ccb1c`: when elements remain
it stores rmp_serde tag 4 with `len - remaining` and drops the Exchange,
read statically, not interpreted), and the text of the errors.

## Implementation

- `node115_abci::state::state_file`: `StateFileError::NotARecord` is replaced
  by `InvalidType { expected, unexpected }` with a new `Unexpected` type. A
  bin record is `InvalidLength` 0 when empty, otherwise `InvalidType` with its
  first byte against the record's first field; strings, scalars and
  extensions are rejected as #115 does. No new dependency, no lockfile
  change.

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) authenticates the target, both
  callers' `edx = 0`, the bin branch and call, the empty-body
  `invalid_length(0)` and the first-byte reader of `0x2fe66b0`, the three
  templates (`0x44f07a`, `0x44a7ff`, `0x4325c4`) and every `expected` text
  (each `&dyn Expected` is resolved through its vtable to the `&str` or the
  `expecting` function's `leaq`/`movl` string), reruns the 189
  interpretations and requires [records.tsv](records.tsv) to equal them. Four
  controls are each caught: callers passing `edx = 1` (bins then fail as
  `Bytes`), an edited records row, a patched length argument (`xorl %esi,
  %esi` -> `xorl %edx, %esi` at `0x2fe6733`), and a wrong `expected` text.
- Interpreter: [`emulate.py`](emulate.py) runs `0x32caf70` with every direct
  call followed; indirect calls resolve through RELATIVE relocations or
  modelled libc imports; the three allocating error constructors are stubbed
  (template and arguments recorded, tag 6 written); `cvtss2sd` is done here.
- Test results: `src/node115-abci/tests/state_file_forms.rs` (3 tests: all
  189 records through `read_state_file`, bin texts, a control). The
  framing, scalars, times, guards and gas-auction tests still pass. See
  [offline.log](offline.log).
- Runtime logs: [offline.log](offline.log). Only the reconstruction and its
  tests ran.

```sh
p=research/work-items/RE-012-i11358-state-file-exchange-forms
python3 -B $p/verify.py
CARGO_TARGET_DIR=work/abci-target cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file_forms --test state_file --test state_scalars --test state_times --test state_guards --test state_gas_auctions
sha256sum -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change. Next
question: the inline array path of `0x32caf70` past `locus` (with a complete
Locus from lane i11359's readers), including the tag-4 check after element 58.
