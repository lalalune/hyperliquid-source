# RE-001 / #3906: foundation lower half, wave 7

Nine functions of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`): the typed
file readers and writers of the base crate. Every rebuilt function has the size of the whole FDE and equals it in all
7,725 bytes outside 212 operands (7,781 of 8,573 bytes are raw-equal).

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x15016f0` | 1,019 | 913 | optional file reader: None for a missing file, else read_typed::<ApiSecrets> |
| `0x1501b80` | 950 | 852 | file reader for a usize: zero on any error |
| `0x1504330` | 1,127 | 1,038 | typed file writer for BugAlertAcks |
| `0x1504c10` | 1,127 | 1,038 | typed file writer for CritMsgIgnores |
| `0x15047a0` | 1,127 | 1,046 | typed file writer for a String |
| `0x1505080` | 879 | 810 | typed file writer for the unit value |
| `0x15053f0` | 1,225 | 1,112 | typed file writer for the lrch/vs/hb/hbm enum |
| `0x15a3ac0` | 204 | 172 | JSON serializer of the lrch/vs/hb/hbm enum (serde_derive expansion) |
| `0x1502f90` | 915 | 800 | temporary path with its directory, falling back to /tmp |

Owner: foundation, first-party. `0x1502f90` replaces the unmatched candidate of `RE-009-node115-tmp-path`; that window
is retired from `storage-p01-rebuilds.json`. The other eight were unregistered.

## What they do

- `write_typed`: `/dev/null` is accepted and ignored. A path ending in `.rmp` (any case) gets MessagePack with field
  names, every other path pretty JSON. Then the parent directory is created and the bytes go to the publication step
  `0x15024a0`, which also receives the caller's location.
- `read_optional`: `None` for a missing file, otherwise `read_typed`. `read_or_default`: zero on every error; the error
  is dropped without a message.
- `tmp_path`: `<tmp_dir>/tmp/<name>`, or `/tmp/<that path>` when the first directory cannot be created and the second can.

## What the source shape shows

- `ensure_dirs` picks its directory with `let dir: &str = parent.get_or_insert(path)`. This is the register swap that
  `RE-009-node115-tmp-path` left open. `unwrap_or`, `match`, `if let` and over 40 other forms give the swapped registers, a
  different size or no inlining. All six functions here that contain `ensure_dirs` need it, and the separate
  `ensure_dirs` `0x15020f0` still matches.
- The same source also gives `0x1505a50` (`touch`, 281 bytes) when it passes `&Vec::new()`; with `&[]` the last call
  becomes a tail call. That window is registered by the storage work and gets no credit here.
- `read_or_default` is a function of its own that contains the reader, not a caller of a shared reader.

## Sources

`fu.rs`, `limited.rs`, `others.rs`, `build_mode.rs` and `static_config.rs` start from `RE-009-node115-file-utils`,
`api_secrets.rs` and `gc/` from `RE-002-i3929-p01-api-secrets-readers`, the two record types from
`RE-002-i3929-p01-crit-msg-encoders`, the request kinds from `RE-009-node115-foundation-state-writer-inline-values`.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is executed or linked.
- 162 of 212 operands are proven: compiled or toolchain callees equal the node's destinations outside their own
  operands, constants, jump table, vtable, error message and panic location are the same, imports have the same name.
  `STATIC_CONFIG` is bound to `0x64f06c0` by `plan.json`, as in earlier packets.
- 50 are not: `write_bytes` (`0x15024a0`) is a stand-in, `is_dir` and `is_file` compile to 221 bytes (291 in the node),
  and the error closures pass `io::Error` to its drop by value where the node passes a pointer. Rmp `write_str`, the two
  MessagePack newtype serializers (`0x159a170`, `0x1599dc0`) and two std file functions differ in the same way or in size.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

Function names other than those in the node's messages are inferred. The codegen-unit count is a build device. No
component gate changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
