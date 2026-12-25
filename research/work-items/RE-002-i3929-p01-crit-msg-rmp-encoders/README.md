# RE-002 #11389 · MessagePack encoders of the crit_msg_ignore and bug-alert-ack tracker records (partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389). No gate change. Write-side companion of
[RE-002-i3929-p01-crit-ignore-rmp](../RE-002-i3929-p01-crit-ignore-rmp/) and
[RE-002-i3929-p01-crit-ignore-seq](../RE-002-i3929-p01-crit-ignore-seq/).

This packet registers **2 relocation-qualified windows, 601 bytes** (547 raw-equal bytes; neither window is raw-equal
in full, because both hold relocation fields: 10 call targets that differ by address only and 6 data references
that compare equal). Both are serde_derive 1.0.229 expansions of first-party records, so they are tagged component
`foundation` with no dependency tag.

| #115 | bytes | function |
|---|---|---|
| 0x1508e00 | 285 | `<Ignore as Serialize>::serialize` into `&mut rmp_serde::Serializer<&mut FallibleWriter, StructMapConfig>` |
| 0x1509490 | 316 | `<BugAlertAck as Serialize>::serialize` into the same serializer |

The part-list labels of both entries (hl_nes_lib `Hash` Deserialize, serde_core `visit_u8`) name neighbouring
windows, not these functions.

## Observations (from #115)

- The tracker file writers 0x1504c10 (`CritMsgIgnores`) and 0x1504330 (`BugAlertAcks`) pick rmp_serde
  `to_vec_named` when the file extension equals `rmp` (case-insensitive, 0x159fca0) and serde_json otherwise.
- The rmp path reaches these two functions through `serialize_newtype_struct` 0x1599dc0 / 0x159a170 and
  `collect_seq`; the field names `until`, `required_matches`, `code_location`, `last_seen_before` are written as map keys.

## Source and build

`harness/` is a crate named `base` with the four record types
(`Ignore { until: NaiveDateTime, required_matches: Vec<String> }`, `CritMsgIgnores(Vec<Ignore>)`,
`BugAlertAck { code_location: String, last_seen_before: NaiveDateTime }`, `BugAlertAcks(Vec<BugAlertAck>)`) and
`to_vec_named` / `to_string_pretty` callers, built with rustc 1.95.0, ThinLTO, codegen-units 2, jemalloc, against the
vendored crates the Cargo.toml patch table names (serde 1.0.229, serde_json 1.0.152, rmp 0.8.14, rmp-serde 1.3.0,
chrono 0.4.38).

**Modelling device, stated plainly:** `pad` is a module of 25 synthetic `filler` functions with no counterpart
in the node. It only makes the compiler place rmp_serde/rmp/serde_core code in one codegen unit and the derive impls,
callers and chrono in the other, as the #115 addresses suggest. Without it (control run in `offline.log`) the same
source produces **0 windows**. The bodies are compiled from the source above; no relocation value was taken from #115.

## Reproduce

`bash research/work-items/RE-002-i3929-p01-crit-msg-rmp-encoders/regen.sh` from the repository root (about one minute).
`offline.log` is the raw output of that script, including the control and the near misses.

## Not matched (near misses in offline.log, not registered)

`serialize_newtype_struct` 0x1599dc0 / 0x159a170 (931 B; best build 926 B, similarity 0.97), `collect_seq` over
`Vec<String>` 0x1599750 (797; best 794, 0.97), the owned-`Vec` element serializers 0x1508f20 (544) / 0x15095d0 (592),
0x1599a70 (839) and `write_array_len` 0x159f130 (718) have no same-size build here.
