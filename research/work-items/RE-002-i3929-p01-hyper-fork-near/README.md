# RE-002 · hyper-fork client: same-extent comparisons from the p01 fork harness

- **Issue**: #11389 (vendored-crates part p01). **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Source builds**: rustc 1.95.0 ThinLTO objects of the committed
  [RE-002-i3929-p01-hyper-fork-client harness](../RE-002-i3929-p01-hyper-fork-client/harness/), in three variants:
  `fork2-N` (the harness as committed, hyper feature `stream`), `fork-N` (same harness without `stream`) and
  `fork3-N` (as committed plus [field-order.patch](field-order.patch) applied to the fork after `setup.sh`).
  N is the probe crate `codegen-units` value; the full list is in the command in [offline.log](offline.log).
- **Credit**: dependency windows (`vendored-crates`, crate `hyper`, the `z_forks/hyper-fork` copy). No
  first-party credit and no gate change.
- **Claim status**: observation for the byte comparisons; inference for which generic instance each target is.

## Result

Seven complete FDEs on the p01 part list now have a same-length compiled comparison window (12,970 B,
11,486 B raw-equal):

| Start | Bytes | State | Equal non-reloc. B | Build | Function |
|---|---:|---|---:|---|---|
| `0x15cd520` | 4,959 | unmatched same-extent candidate | 4,138 | fork2-28 | `<hyper::proto::h2::client::ClientTask<B> as Future>::poll` |
| `0x15e83a0` | 2,347 | relocation-qualified match | 2,211 | fork2-14 | `<hyper::common::lazy::Lazy<F, R> as Future>::poll` |
| `0x16e4210` | 2,347 | relocation-qualified match | 2,211 | fork2-14 | same body as `0x15e83a0` |
| `0x16cae70` | 1,718 | unmatched same-extent candidate | 1,501 | fork2-5 | `<hyper::proto::h1::dispatch::Client<B> as Dispatch>::recv_msg` |
| `0x15a8900` | 533 | relocation-qualified match | 437 | fork3-12 | drop glue of the `ConnectingTcp::connect` future |
| `0x174ccc0` | 533 | relocation-qualified match | 437 | fork3-12 | same body |
| `0x2a938c0` | 533 | relocation-qualified match | 437 | fork3-12 | same body |

No window is raw-equal: relocation fields are not filled. Every number is in [offline.log](offline.log).

## The two unmatched candidates (observation)

- `ClientTask::poll` (`0x15cd520`): the mnemonic sequence is equal. One call at +0x37c is a direct `call rel32`
  in #115 and `call [rip+GOT]` in the build; the one-byte shift is absorbed by the alignment `nop` at +0x4f7.
- `Client::recv_msg` (`0x16cae70`): one cleanup instruction differs at +0x663: #115 passes
  `lea rdi, [rsp+8]` to `drop_in_place::<hyper::Error>` (`0x16ce080`, which loads through the pointer); the build
  passes `mov rdi, [rsp+8]` to a local copy of that drop whose pointer argument LLVM promoted to a value.
- *Inference*: both differences are callee placement across codegen units (direct versus GOT call, internal
  versus shared drop glue), not source differences. No `codegen-units` value tried here gives both at once.

## Field order (observation and inference)

[field-order.patch](field-order.patch) moves the two fields the fork adds to `ConnectingTcpRemote`
(`dst_url`, `override_addr`) after the upstream fields. Only with it does the connect-future drop
(`0x15a8900` and copies) compare relocation-qualified. The patch swaps lines inside one struct, so no
Location line number changes. *Inference*: the fork declares the new fields last.

## Limits (unknowns)

- `Lazy::poll`: the target references `hyper-fork/src/common/lazy.rs` Locations at lines 69 and 71; hyper 0.14.16
  (and 0.14.13 to 0.14.18) has them at 71 and 73. The machine code is equal outside relocation fields, but the
  fork's `lazy.rs` is two lines shorter above line 69 and which lines differ is unknown. The Location data are not
  part of this comparison.
- Relocation targets are not compared. Equal machine code shows the same generic body, not the same type
  arguments; the labels name the candidate symbol only.
- Targets are restricted to [only.txt](only.txt), the 213 p01 part-list FDEs without a window when this packet was
  made. Same-length candidates for 123 of them were rejected as too dissimilar (`stats` in census.json).

## Reproduce

Build the client harness per its README (`setup.sh`, then `cargo +1.95.0 build --release` with
`-C save-temps` for each `codegen-units` value), apply `field-order.patch` inside `hyper-fork` for the
`fork3` builds, and copy each build's probe objects into one directory per build. The full census command
(every `--build LABEL DIR HARNESS` triple) and its output are the first lines of offline.log. Then:

```
python3 research/work-items/RE-002-i3929-p01-hyper-fork-near/census.py --verify
python3 tools/register_census_delta.py research/work-items/RE-002-i3929-p01-hyper-fork-near
```
