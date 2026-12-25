# RE-007 #3916 risk-18 | Outcome payload type errors on node #115

Linux x86-64 target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `7f21f18d2f99514a8d8d5c84635931ecb883bada` plus this change.
Boat could not fast-forward (missing Git object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787).
Compared the two Rust directories and prior caller evidence against
origin/main `668936e31c520e6c4940a0b963c5bbdc6ecee29a` with no base differences.
Static ELF analysis only. Only independently built Rust ran.

## Question and change

RE-014-node115-outcome-payload suspended on every type mismatch. Does a
wrong-type value actually leave the cursor and depth suspended? The only
crate unit, src/node115-outcome-payload/lib.rs, now connects payload, pair
and string dispatch to completed nonnumeric failures. It retains the path
module node115-json-string-scanner unchanged and has no Cargo dependencies.
The public Failure enum gains InvalidType with an Unexpected value. Consumers
matching exhaustively must account for it. The two new tests cover nested
cleanup, error priority, objects, sequences, escaped strings and malformed
bytes. This packet adds a static verifier, logs and manifest only.

## Observations

The seed catalogue has no address seeds. The verifier follows the FDE TSV
leads back to nine .eh_frame records, checks the known CIE R encodings and
decodes complete spans. See offline.log for instruction bytes and edges.
The enum calls both readers at 25d8de1 and 25d8e18. Four calls to 1d76fd0
occur in the two struct readers, tuple reader and string reader.
The registered JSON lookahead and string reader already have 775/775 and
352/352 equal bytes. The question, standalone and tuple rows still show
202, 222 and 121 unequal bytes respectively. Recounting question directly
from RE-010-alt-trading-state-json-decoders/bodies.bin gives 202 unequal
bytes inside 208 relocation bytes, zero outside. No masks applied.
The call at 1e07c4b has a zero object displacement and resolves to 1d76fd0
in the ELF. This alone cannot prove the object's symbol placement.

At 1d76ffa the biased switch indexes 33 signed offsets at 5cf158.
The f/t/n arms store cursor +1, then check bounds and store the cursor
past each byte before comparing it. EOF selects 5 and mismatch selects 9,
both reaching 1d77b20. Success stores words 0/256 or byte 7. The bracket
and brace arms store 10/11 without advancing. The quote arm calls through
64e08f8 to 5c56b60 and uses tag 5 on success. The shared type path calls
through 64e0900 to 5c54bd0. Both slots have RELATIVE relocations.
Other unrecognized starts outside number dispatch select code 10 through
1d75420. In the pair reader the error branch at 1e4159f joins the checked
depth restoration at 1e4162a when enabled, then calls 1d77cf0. That helper
stores the advanced cursor for a closing bracket at 1d77da9.

## Interpretation and limits

The tags represent booleans, null, sequences, maps and strings in the
visitor context. The Rust errors retain these distinctions and allow
existing end checks to run. For example, in `[[tru]]!` the first bracket
is consumed as a mismatch, the second by cleanup, and code 9 survives the
outer end failure. Numeric lookahead (1d76380), unknown fields, formatted
positions, native ownership and allocation paths remain open. The scanner
uses bytes without adding UTF-8 validation. No native execution, ABI,
whole-function identity, new registerable bytes or gate change is claimed.
The optimized Rust method is 587 bytes with six relocations including the
string helper and bounds panic. Its unmodified hex and ELF fields are logged.
The comparison uses static branch interpretation, not native runtime output.

## Replay from repository root

```sh
make doctor >work/d18 2>&1
make verify >work/v18 2>&1
p=research/work-items/RE-007-node115-part-risk-18-proof
cargo +1.95.0 test --manifest-path src/node115-outcome-payload/Cargo.toml --offline --locked -j2 >work/t18 2>&1
rustfmt +1.95.0 --edition 2021 --config skip_children=true --check src/node115-outcome-payload/lib.rs
python3 "$p/verify.py" >work/replay18
cmp "$p/offline.log" work/replay18
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor and verify passed on the base (39 imported files, 15081 packet
manifests). tests.log keeps sorted Cargo result lines. The scanner has
unused APIs in this crate. The verifier uses Capstone and pyelftools and
compiles a Rust probe under work/. It derives suffix bytes from the target
comparisons and checks cursor, depth and result for three complete tokens,
every nonempty proper prefix and a question-mark substitution at each suffix
position. The captured ELF and prior evidence stay read-only.
