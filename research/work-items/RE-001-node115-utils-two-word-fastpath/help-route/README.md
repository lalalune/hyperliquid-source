# RE-001 #3929 — synthetic help dispatch in node-runtime

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c84b52052702849eaca7636d6db61fc5fb28d6ff. MIT analysis.

## Reproduce

Change types: non-ui

Test results: Python 3.12, Capstone 5.0.7, binutils 2.42 and Rust
1.95.0 on Linux. From root with cached crates

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/help-route
python3 -B "$q/check.py" >work/help.log && cmp work/help.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records FDEs, VA, bytes, edges,
controls, hashes and the debug harness results. Text offset is VA minus
0x1000. Data at 0x46cb5e uses VA directly. Only the probe runs. The full
hl-node --locked library build rejected its existing lock at a8e93d8ca.
The isolated probe uses the five actual imports of unchanged cli.rs and
node-runtime vendor patches, plus clap 2.34.0 without default features.

## Evidence

Proof of change: Recovered the direct edge 0x163335c → 0x1636460 and
two previously untested cases. Replay derives all fourteen names from
factory writes via tools/node115_cli_command_factory.py. It checks four
existing full linked dependency bodies including create_help_and_version
and both final diagnostic constructors. The registration at 0x1637fd0
requires nonempty children, clear bit 29 and set bit 10. It appends
help at base +0x160 with stride 592 and increments length +0x168.
The caller compares four bytes and rechecks bit 10 via index 35.
RDI points to result +0x70 on the caller stack, RSI is the parser,
RDX receives saved RCX (remaining iterator). The high-bit-only first
word skips propagation. Otherwise the caller forwards all 56 bytes
to the saved output pointer via 0x16345eb.

## Implementation and comparison

Inferred clap Parser::parse_help_subcommand scans name +40/+48 before
aliases +80/+88/+96 with 24-byte elements. Another help token sets
the low byte at stack +216 via 0x1636872. The test at 0x1637448 selects
a positional with the 44-byte description at 0x46cb5e. Lookup failure
calls Error::unrecognized_subcommand at 0x16371ac. Rendering calls
Parser::_help at 0x163778d. Both forward the same 56-byte layout.
Seven changed immediates and a shifted call fail the checks.

## Results and limitations

32/34 projected outcomes agree. In src/hl-node/src/cli.rs parse_args,
the help arm only resolves Subcommand::parse. RE-012 should handle
the generated child separately, render its positional help for
help help and reject x for help help x. Check these against the two
retained negatives. The probe uses default clap help settings with
the recovered names, without claiming every root setting, alias,
exit code or rendered byte. No captured execution, new byte window,
full build or gate. Next trace the iterator collector at 0x165ae70.
