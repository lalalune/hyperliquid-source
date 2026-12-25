# RE-002-node115-hyper-h2-instances: hyper, h2 and helper bodies rebuilt from the published crates

- **Component**: vendored crates and forks (#11389, #11388). **Status**: observation (byte comparison), no gate change.
- **Target**: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which uncovered FDEs do plain hyper 0.14 clients and servers reproduce when the driver crate is split
  into different numbers of codegen units?

## Result

58 complete FDEs (78,260 bytes, 70,222 equal before relocation) equal a compiled section outside its relocation
fields. The largest:

| Start | Bytes | Function |
|---|---:|---|
| `0x2e77b10` | 11,572 | hyper-fork `h1::role::Client::parse` |
| `0x2a76af0` | 11,153 | h2 0.3.26 `Prioritize::poll_complete` |
| `0x2b65380` | 6,982 | hyper-fork `<pool::Checkout<T> as Future>::poll` |
| `0x175a970` | 4,758 | hyper-fork `h1::io::Buffered::poll_flush` |
| `0x2e28870` | 4,501 | hyper-fork `h1::io::Buffered::poll_flush` (second copy) |
| `0x1729150` | 4,079 | hyper `h1::conn::Conn::encode_head` |
| `0x1724620` | 3,855 | futures-util `<Select<A, B> as Future>::poll` |

[census.json](census.json) has every window with its build, relocations and one status per reference.
[offline.log](offline.log) has the printed list. Two more bodies had the same bytes outside relocations and were
**refused**, `0x1708e70` and `0x2b913d0` (`SendStream::on_user_err`), because a constant they load differs in the target.
They are not registered.

## Builds

The build name in `object` is `<harness>-<codegen-units of the driver crate>`.

| Name | Harness |
|---|---|
| `axum` | [harness/axum](harness/axum): axum 0.6.20 router with `ConnectInfo<SocketAddr>` over hyper 0.14.29 |
| `https` | `../RE-002-node115-h2-vendor-hyper-single-io/harness/https-client`, unchanged |
| `fork-all` | `../RE-002-i3929-p01-hyper-fork-client/harness` plus [harness/buf-lines.patch](harness/buf-lines.patch) in `hyper-fork` |
| `fork-tls` | `fork-all` plus `../RE-002-i3929-p01-hyper-fork-near/tls-only-probe.patch` (no plain HTTP client or server) |

All use rustc 1.95.0, ThinLTO, overflow checks and prefixed jemalloc.

*Observation*: with stock `src/common/buf.rs`, both `poll_flush` bodies already have equal code, but the panic
Locations in that file have other line numbers. *Inference*: the fork's `buf.rs` is laid out as
`buf-lines.patch` writes it (imports in one block, `new` on one line). The patch changes line numbers only.
All fork Locations in the two bodies then agree in line and column. Other layouts with the same line and column
numbers would fit equally well.

## Comparison

[census.py](census.py) uses the matcher of `RE-002-i3929-p01-hyper-fork-client`: whole FDE equal outside relocation
fields, every field decoded from the target, compiler-private data compared at the decoded address, Locations equal
in line, column and path below the crate directory. It adds switch jump tables: every table entry in the target must
lead to the same offset inside the function as the rebuilt entry. Four windows use that rule: `0x175a970`,
`0x2a76af0`, `0x2e28870` and `0x2e77b10`.

[controls.py](controls.py) needs the rebuilt objects. It re-derives the reference statuses of all windows, then changes
one target byte at a jump table or constant and requires a refusal. Its output is at the end of `offline.log`. The
test repeats the comparison without objects and has its own changed-byte control.

## Limits

- Callees are reported, not required: `callee-differs` means the function called there differs from the one this build
  calls, `callee-not-in-build` that the build has none to compare. So a window is a body match, not a closed call tree.
- `source_symbol` is the name in the rebuild. Drop glue and other type-generic bodies can be equal for several types,
  so for windows without a Location the type arguments are candidates, not proof. The label `hyper 0.14` covers both
  trees in the node, `z_forks/hyper-fork` (0.14.16) and `z_vendor/hyper`. Only the Locations tell them apart.
- The number of codegen units per build is a search device and says nothing about how the node's crates are split.

## Reproduce

Build each harness once per unit count in `census.json`, with its objects in a directory named as above:

```sh
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked \
  --config profile.release.package.<driver>.codegen-units=<n>     # hl_ax_probe, hl_h2_probe or hl_hf_probe
p=research/work-items/RE-002-node115-hyper-h2-instances
python3 -B $p/census.py --generate <build dirs>    # rewrite bodies.bin and census.json
python3 -B $p/controls.py <build dirs>             # negative controls
python3 -B $p/census.py                            # check the committed packet
python3 tools/run_tests.py --only tests/test_node115_hyper_h2_instances.py
```

Next: `0x24a0f10` (4,726 bytes, h2) and `0x2b6f160` (3,045 bytes, two copies) are still open. Their closest rebuilt
candidates, `Settings::poll_send` and `FramedRead::poll_next`, have 2,403 and 2,421 bytes; both names are guesses.
