# RE-012 #11361 exchangeStatus from a MessagePack checkpoint

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope covers the two timestamp inputs to the exchangeStatus response on a
selected successful checkpoint decode. The Rust implementation is an
independent projection of fields from an offline input.

## Observation

The selected Context reader at `0x30d1c60` uses dispatch table `0x68ac4c`.
Field 2 is height, field 5 is time and field 6 is prev_time. Field 5 calls
`0x3d4f3c0` at `0x30d250b` in the map path and `0x30d38aa` in the
sequence path. The stub passes the name `Time` to `0x2f6ca60`, whose call
at `0x2f6ca9c` reaches `0x2f6fa30`. The current time occupies
`+0x60..+0x6c`. The previous time begins at `+0x6c`.
The selected Context and height copies are tracked by
[the keyed clock packet](../RE-017-node115-messagepack-context-clocks/README.md),
[the positional clock packet](../RE-009-node115-positional-context-clock-pair/README.md)
and [the height and round packet](../RE-017-node115-checkpoint-round-source/README.md).

The following join uses ELF virtual addresses and exclusive end offsets.
[The Exchange Time packet](../RE-012-i11358-state-file-times/README.md)
identifies the three Time arms and their parser outcomes.

| Boundary | Selected deadline transfer |
| --- | --- |
| Exchange map | Table `0x655820`, slot 16, jumps to `0x2fd7f0b`. At `0x2fd7f30` the same `0x2f6fa30` reader receives `Time`. On tag 9 the date dword and seconds/nanos qword move to `rsp+0xc0` and `rsp+0x4b8`. |
| Exchange result | `0x2fe4e9c..0x2fe4eb8` reloads those slots and stores them at result `+0x2774` and `+0x2778`. The adjacent clock begins at `+0x2768` and the next begins at `+0x2780`. |
| Wrapper | Caller `0x32cb0dc` uses result base `rsp+0x4060`. On the selected successful path `0x32cb236` copies `0x2780` bytes from `rsp+0x4088` to `rsp+0x9820`, both at relative offset `+0x28`. The copy beginning at `rsp+0x97f8` spans `0x27a8` bytes at `0x32cb7ac`. The ordinary outer copies and allocation follow the height packet. |
| Materializer | `0x3c2e860` keeps input in R14 and output in RBX. The `0xba0` prefix copy retains height and current time. At `0x3c2f090..0x3c2f0ab`, an eight-byte transfer from `+0x2774` to `+0x4294` followed by four bytes from `+0x277c` to `+0x429c` retains the entire deadline. |
| Named writer | At `0x5481032` the compact address is `+0x4294`. The next instruction references the 20 bytes `post_only_until_time`. The call is at `0x548104b`. |

The [materialized clock packet](../RE-012-node115-i11361-status-clocks/README.md)
tracks the compact and expanded readers of those fields. In particular, a
one-nanosecond lead affects the comparison even when the returned millisecond
timestamp is unchanged.

## Scope and limits

`StateFile::exchange_status_clocks` decodes Context height and current time
and Exchange slot 16 from the existing MessagePack reader. It reuses the
integer and Time value codecs. The projection requires map-form Exchange
and Locus, a complete thirteen-field Context (map or sequence), and zero
trailing bytes. These are local admission limits. Optional Context defaults
and arbitrary numeric key forms have no new acceptance claim. Other fields
are framed and left opaque. The synthetic tests intentionally use placeholders
for unrelated fields.

`hl_node::abci_state_file::apply_exchange_status` checks the existing
chain name and snapshot height before publishing the pair to the in-process
Info API. An invalid selected clock, wrong chain or height, duplicate
Context field or incomplete document leaves the reply unchanged. The
caller remains responsible for choosing an authoritative snapshot.

The separate `hl-node` engine restores its own ledger checkpoint and returns
the replay time in milliseconds. Its `new_abci_state` path does not pass
the decoded Exchange deadline to the HTTP reader. The state file command
only inspects framed files. Preserving this distinction avoids inventing a
deadline or losing a nanosecond by reconstructing one from ledger time.
No engine restore, live HTTP change, replay of subsequent deadline changes,
checkpoint authentication, full state equivalence or module gate is claimed.

## Reproduction

Run from the repository root with the pinned local ELF, Python 3 and
Capstone 5.0.7. The script verifies the ELF digest before inspecting the
target, reads FDE-bounded instruction windows and rejects ten independent
in-memory displacement changes. See [raw output](replay.txt) and
[offline test output](validation.txt). No captured executable or external
service is used.

```sh
p=research/work-items/RE-012-node115-i11361-status-checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/replay.txt" -
python3 -B research/work-items/RE-017-node115-messagepack-context-clocks/verify.py --check
python3 -B research/work-items/RE-017-node115-checkpoint-round-source/reproduce.py --check
python3 -B research/work-items/RE-009-node115-positional-context-clock-pair/verify.py
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test state_file --test state_file_forms --test state_times
cargo test --offline --locked --manifest-path src/info-api/Cargo.toml --test exchange_status_clocks
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test exchange_status_checkpoint
```

The host default OpenSSL 4 was rejected by the vendored dependency.
The node test used the installed OpenSSL 3 headers and libraries and a
local static RocksDB 8.1.1 archive. The archive SHA-256 was
`e0aa40fe83720583b29299ab7ec253670b52b399e6947b3d6ec4b20340ca876c`.
