# RE-012 | Keep missing run values distinct from explicit empty input on node #115

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `dddf1758cb918c3bdbd05fb854217fa69ada01d7`. Addresses are linked ELF virtual
addresses before load bias. All analysis is offline.

## When can a run option fall back to its default?

A trailing `--replica-cmds-style` used to select Actions in the runtime
despite the missing value. With `--write-user-clearinghouse-states --write-trades`,
the front end consumed the switch as text and lost the writer. The runtime
instead dropped the clearinghouse request. The [settings reader](../README.md)
expects parsed keys. It cannot recover the missing input afterwards.

## Static observations

The common [declarations](../../RE-012-node115-cli-common-settings/README.md)
use 0x424 for these two options. The style option uses the internal key
`actions`. The path below uses ordinary settings, a single occurrence,
no argument group conflicts and no required-equals or leading-hyphen override.

1. A name without an equals sign clears the suffix pointer at 0x1631b87.
   The long option call at 0x1631c90 passes that pointer in RDX and the
   record in R8. In 0x163a070 the null arm takes the 0x4 bit branch.
   0x163a239 records an occurrence. With 0x2000 clear, the null arm at
   0x163a366 returns tag 1 and the internal name pair. An explicitly empty
   attached value instead has a non-null pointer. With the same 0x4
   bit, 0x163a195 routes its zero length to the value path at 0x163a1e2.
2. The next-token classifier at 0x162c890 dispatches tag 1 to a lookup
   over 0x1e8-byte options. At 0x162cdfe the 0x10 bit of the upper
   flag byte (mask 0x1000) is clear. With the ordinary zero local at
   +0xc, two leading dashes and length greater than two return one
   through 0x162ce4f. Ordinary text returns zero. At 0x1631290 zero
   reaches the pending-name lookup and 0x1631720 value call. The other
   path can dispatch a new long option at 0x16317e3.
3. On exhaustion 0x1632f9a saves the pending tag. The finalizer call
   at 0x16343d1 passes it and the name in a three-word record. After
   the preliminary checks, 0x164dfe9 selects tag 1 and looks up that
   internal name. The missing-entry and zero-value arms at 0x164ed91,
   0x164eea3 and 0x164ef18 reach 0x1652fae unless a zero minimum is
   explicitly allowed. The matched-option pass also loads the value
   count at 0x165019f. With no explicit min/max, zero at 0x1650c72
   reaches 0x1650cc8. Both error sites call 0x16725e0. The template
   at 0x43cc1b says a value is required.

## Inference and limits

Treat the two bare run options as missing values before defaults are
applied. This changes neither the output constructor nor the meaning of
explicit empty clearinghouse input. Both modes cover omission, empty,
separate text, attached option-looking text, a valid style, end of input
and a following writer. This is a bounded interpretation of the branches,
not a reconstruction of the entire matcher. Repeated keys, single-dash
options, error ordering and help/terminator handling remain separate.
Next trace the repeated-occurrence validator and any default injection.

## Replay

From the repository root with the pinned LFS object and GNU binutils on PATH.
The [target transcript](target.log) retains the selected instructions and bytes,
the containing unwind ranges and relocation destinations. Tool versions affect
disassembly formatting. No machine-code similarity metric or masking is used.

```sh
mkdir -p work
python3 -B research/work-items/RE-012-startup-output-settings-115/pending-run-values/replay.py > work/value-target.log
diff -u research/work-items/RE-012-startup-output-settings-115/pending-run-values/target.log work/value-target.log
cargo +1.95.0 test --manifest-path src/hl-node/Cargo.toml --offline --locked --test pending_run_values
```

Python 3.14.7 / GNU objdump (GNU Binutils) 2.47.20260726 / rustc 1.95.0 (59807616e 2026-04-14). No captured program was executed.
No component gate changes or whole-parser or whole-node equivalence claims.

[Focused output](tests.log) includes the base failure and the passing run.
To repeat the failure, copy only `src/hl-node/tests/pending_run_values.rs`
onto the base above and rerun the same Cargo command with the locked dependencies
cached. These tests run reconstructed Rust only. They do not establish binary
equivalence or exact error text.
