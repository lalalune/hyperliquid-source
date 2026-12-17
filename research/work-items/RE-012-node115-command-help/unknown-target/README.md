# RE-001 #3906 | Unrecognized positional help target

Node runtime, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d0bbc0289fe4dbe3cc38b5582dc457c49d9ef3f6. Independent MIT changes to
src/hl-node/src/cli.rs and src/hl-node/tests/command_help.rs.

## Evidence

Change types: non-ui

Proof of change: The reconstructed `hl-node help absent` used the generic
unknown-command message. It now names the failed target and shows positional
help usage. A bare unknown command retains its separate path.

Test results: before.log records four passes and one failure on
e1f94a8595da64f6a3bf0825cae0a3803d403eec with the new test before formatting.
The refresh left src/hl-node unchanged. after.log records five passes on
the patched base, including case, empty string, extra token, all fourteen
valid commands and omitted command controls.

Runtime logs: Both logs keep the version, command and raw test run from
the test executable onward. Only reconstructed Rust ran. From the root
after make index fde-index, use Python 3.12.3, GNU binutils 2.42 and
Cargo/rustc +stable 1.97.1 on Linux x86-64. For the negative run apply
only the test diff.

    p=research/work-items/RE-012-node115-command-help/unknown-target
    bash "$p/replay.sh" | sed 's/ *$//' | diff - "$p/target.log"
    cargo +stable test --locked --offline --manifest-path src/hl-node/Cargo.toml --target-dir work/3906/target --test command_help -- --test-threads=1

## Observations and interpretation

target.log contains selected linked ELF VAs decoded from unwind starts,
without symbol annotations or byte masks. The [generated help command](../)
matches length four and little-endian help at 0x163331d and 0x1633327.
Setting 35 selects 0x166abd4 via 0x46d1b0, testing bit ten, initially
set at 0x163a560. The enabled branch calls 0x1636460 at 0x163335c.

The loop saves the token at +0x30/+0x58, checks child names by length
and bcmp at 0x1636670 and 0x1636685, then checks aliases. A nonfinal
match selects the child at 0x16366a2 and advances by 24 bytes. No children
or exhausted aliases branch to 0x163688a. The current token reaches
+0x5c0 via 0x163699f or 0x163713f. The app name comes from root +0x38
with +0x20 fallback. At 0x16371ac these feed the [clap error constructor](../../RE-002-node115-clap-default-errors-link/).
Template 0x43cc77 interleaves error prefix, token, usage label, program
and help flag. Its literal newline and tab precede the program. The kind
3 store at 0x1674eab propagates through 0x16371c1 and 0x1634605 to the
[diagnostic path](../../RE-012-node115-cli-empty-help/), distinct from
omission kind 12. Replay includes that packet's two corruption checks.

This implements plain text for canonical hl-node. Exit 2 and final newline
are local conventions. Native process status, color, renamed binaries,
recursive help about help and full helper equivalence remain open. Next
trace the ordinary bare unknown-token branch separately. No gate claim.
