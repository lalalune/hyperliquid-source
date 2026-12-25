# RE-009 #3923 · Separate wall-clock reads in the ABCI root selector

Component `abci`, Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The new Rust method in
`src/node115-abci/src/engine.rs` accepts a clock callback and reports the
cleanup path's input timestamp. The existing fixed-time method delegates to
it with a constant clock. The fixed-time API could previously conflate dates
or three-hour buckets when work crossed a boundary inside a checkpoint.

## Observed order

Both complete FDEs have 434 instructions in 2,140 bytes. Four calls
through GOT `0x64e0990` resolve to `0x1629690` in each selector. VAs are
pre-relocation image addresses.

| Use | [0x5a07ec0, 0x5a0871c) | [0x5a08720, 0x5a08f7c) | Condition |
|---|---|---|---|
| Cleanup hour | 0x5a080c1 | 0x5a08921 | Checkpoint after linked digest |
| Directory date source | 0x5a08135 | 0x5a08995 | Hour ≥ 2, before chain and AWS eligibility |
| Visor wall time | 0x5a08218 | 0x5a08a78 | Checkpoint after cleanup, before linked history |
| Maintenance time | 0x5a08384 | 0x5a08be4 | Successful selector path outside mode 2, including raw-only and skip |

At `0x5a08148`, RSI points to the second timestamp and EDX holds zero.
The next date operation takes its date word and a signed day delta of −1.
At `0x5a08250` the visor receives the third timestamp at snapshot offset
`0x34`, or the second if the cleanup hour was below two. The maintenance
gate compares the final sample with the retained timestamp, updating
`ctx + 0x460` only on dispatch. The sample in the linked digest helper at
`0x457d25a` belongs to a separate callee. Its existing fixed-time hook stays
in place and the harness checks its count independently.

## Reproduce

From the repository root on Linux x86-64 with the pinned artifact, Python
3.12 and Rust 1.95.0, run

```sh
p=research/work-items/RE-009-node115-abci-end-root-clocks
python3 -B "$p/record.py"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test end_root_clocks_115 --test eob_root_selector_115
cargo +1.95.0 test --release --locked --offline --manifest-path src/node115-abci/Cargo.toml --test end_root_clocks_115 --test eob_root_selector_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`record.py` uses the existing [selector interpreter harness](../RE-009-i3923-eob-root-selector-emulation-115/verify.py)
and reads the authenticated ELF as data. Pass `--write` to regenerate
`clocks.tsv`. The file contains synthetic inputs and observed effects.
Clock triples are unsigned date word, seconds and nanoseconds. Slashes
separate consecutive samples. A dash means absent. `raw` and `linked`
are final history lengths for initially empty histories. No native node,
chain, real filesystem cleanup, network, or host thread runs.

## Checks and limits

Both selectors give the same records for all 17 cases, with 47 direct
clock reads per selector. Tests cover the two-hour cutoff, an exempt AWS
name, a non-testnet chain, midnight between adjacent reads, forward and
backward bucket changes, freeze, invalid hours and partial history effects
on failure. Changing the hour threshold, day delta, visor write offset or
maintenance nanosecond source in an isolated interpreter view changes the
observations in each selector, detecting 8 of 8 mutations. The integration
test consumes the TSV directly. The prior 171 fixed-time cases still pass
in both Cargo profiles. See `offline.log`, `cargo.log` (absolute build root
removed) and `inputs.log`.

The interpretation uses the existing raw-root, serialization, date
conversion, formatting, filesystem and thread stubs. Date words are
synthetic. The Rust result exposes the clock input for the directory
calculation and the cleanup decision. It does not format dates, mutate
the filesystem, execute the maintenance task or reproduce unwinding.
This packet claims selector clock ordering and sampled state effects only.
No byte-equivalence or progress gate is requested. The remaining date
question is how the conversion and previous-day callees handle the ends of
the representable date range.
