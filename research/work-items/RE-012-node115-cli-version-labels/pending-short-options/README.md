# RE-012 #3927 | Short options following a pending child value

Component node-runtime. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT Rust
in src/{hl-node,node-runtime}/src/cli.rs and src/hl-node/tests/pending_short.rs.

## Evidence

Change types: non-ui

Proof of change: a separate -x could silently become a profile name or
writer selection. For --commission-bps -1 the parser could invoke the
decimal callback before detecting the unknown short option. Both scanners
now return those tokens to option lookup. The runtime error uses its
unknown-argument wording. The frontend retains its UnknownOption variant.

Observed linked ELF VAs and raw bytes are in target.log. The RE-012-node115-cli-command-factory
records supply the six profile names and registration sites. The two stores
in the common run builder apply to both run commands (see the factory
pending-child packet for registration and the ordinary settings path).
The eight words are 0x424, with TakesValue set and AllowLeadingHyphen
and RequireEquals clear. The recursive call at 0x1633e56 shares the parser
and the call at 0x16311e3 resolves through 0x64e1b90 to 0x162c890.

Under those settings, length below two branches at 0x162ce1b to clear
EBP. After excluding double dash, 0x162ce29 compares the first byte with
0x2d. Equality jumps to 0x162ce51 to XOR the zero classifier local with
one. Thus a single dash is data while a longer single-dash prefix bypasses
the consume path at 0x1631290. The two immediate mutations in target.log
change the projected decisions. Attached values use the preceding token's
suffix and skip this next-token classification.

The indirect call at 0x163180c reaches 0x16300c0. The option and flag
loops compare EBP at 0x1630433 and 0x1630477 with strides 0x1e8 and
0xf0. Exhaustion at 0x1630463 branches to 0x163071a, before the display
tests. The call at 0x16307c0 resolves to 0x1673b90 (catalogue entry
node115-zforks-w3-vendored-crates-1673b90, clap Error::unknown_argument).
The non-sentinel branch at 0x1631843 bypasses 0x16343d1 validation.
The prediction assumes the recovered child declarations with h and V
as display shorts, as in RE-012-node115-cli-version-labels/pending-chain.
For -xh and -vV the first unknown character therefore wins.
0x16303eb saves the decoded scalar at stack +0x7c. On exhaustion,
0x163071a takes its address and 0x1630730 selects 0x444b25 (one dash,
one substitution). At 0x1673d77 the formatter selects 0x447d27. The
0x11 and 0x37 literal lengths bracket that substitution. Both Rust
diagnostics project this reason with only the first character, while
the frontend error stores the entire original token.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and Rust 1.95.0,
run the following in a fresh work/runtime directory. For the negative
run add only this packet and the new integration test to the reference.
The harness compiles the complete frontend parser prefix up to the
listener code against the actual locked node-runtime debug build and
its dependencies. No stub, captured execution or live I/O is involved.

    p=research/work-items/RE-012-node115-cli-version-labels/pending-short-options
    python3 -B "$p/target.py" | diff - "$p/target.log"
    bash "$p/test.sh" pending_short
    bash "$p/test.sh" pending_short pending_child pending_run_values short_display

## Results and limitations

Test results: 100/100 mismatches before, 0/100 after across two parsers,
ten command/option pairs and five separate tokens. Lone dash, attached
-x and attached -1 stayed values. Both runs used the same new test.
The negative run reused the preceding successful locked cargo build by
omitting the cargo build line of test.sh. Other pending and display cases
are regression checks. The replay of target.py matched target.log.

Runtime logs: before.log and after.log contain rustc and Cargo versions,
both parser hashes, lock hash, per-input decisions and test output.
The two booleans require the recovered reason, including its argument.
The frontend check also requires the original token on the error variant.
The project-wide checks are independent of this focused comparison.

No executable identity, helper closure, new byte registration, masks or
gate change. Full help, usage, color, unmatched long names, non-UTF-8
argv and interactions among multiple failures are outside the projection.
The runtime API has no display actions. Next trace pending root options
through the same scanner and test the precedence of root display actions.
