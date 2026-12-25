# RE-001 #3928 | HeartbeatJailingConfig MessagePack decoders

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. The captured node was only read, never executed.
No gate requested.

## Result

Two complete FDEs that had no comparison window are compiled from source and
equal to #115 outside relocation fields:

| FDE | Bytes | Raw equal | Relocation fields | Equal outside them | Callees equal / not built |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x4838e90 `HeartbeatJailingConfig` `visit_seq` over a byte string (rmp-serde error type) | 394 | 368 | 7 | 366/366 | 3 / 0 |
| 0x4aeedc0 rmp-serde `any_inner` for the `HeartbeatJailingConfig` visitor | 4,660 | 4,393 | 70 | 4,380/4,380 | 22 / 1 |

Both are newly registered (shard `research/byte-windows/consensus-heartbeat-jailing-decode.json`),
5,054 bytes. Relocation fields are masked; every call destination is checked by
`verify.py` to be a #115 function whose bytes equal the compiled callee of the same name
(the one callee the build does not define is reported as not built). No relocation
value was filled from #115. A scan of all #115 FDEs of equal length finds no other
copy of either body.

## Observations

* 0x4838e90 was on the staking part list (nearest label `oracle_hip3::Template`). Its sole
  direct caller is 0x4aeedc0, whose sole direct caller is 0x50dce20, the heartbeat
  configuration file reader of [RE-001-node115-heartbeat-config](../RE-001-node115-heartbeat-config/)
  (node/src/consensus/heartbeat_tracker.rs). 0x4aeedc0 calls the registered field reader
  0x483c4a0 (`dry_run`, `latency_ema_jail_threshold`), and #115 names the type
  `HeartbeatJailingConfig` through the visitor vtable that 0x4aeedc0 loads (`reader_names`
  of the RE-001 bytes visit_seq packet).
* 0x4838e90 loads 0.15 from .rodata as the default of the second field and returns
  `true` for a missing first field. A failed second field calls rmp-serde
  `Error::custom` with `invalid Duration` (16 bytes at 0x452a10).

## Source

[harness](harness/) is the harness of
[RE-001-node115-foundation-bytes-visit-seq](../RE-001-node115-foundation-bytes-visit-seq/)
with one struct added in `harness/l/src/lib.rs` and one `use_it` line:

```rust
pub fn hb_dry_run() -> bool { true }
pub fn hb_threshold() -> Duration { Duration(0.15) }
#[derive(De)] pub struct HeartbeatJailingConfig {
    #[serde(default = "hb_dry_run")] pub dry_run: bool,
    #[serde(default = "hb_threshold")] pub latency_ema_jail_threshold: Duration,
}
```

`Duration` is that harness's float-seconds newtype (finite and not negative, else
`invalid Duration`). The field names and their order come from #115 (field reader and
the writers in the heartbeat packet); the defaults are the values #115 loads. The
names of the default functions are ours.

## Inference and unknowns

* Owner: consensus (the only caller chain ends in the heartbeat tracker's file reader).
* Whether the node names the second field's type `Duration` or another float-seconds
  newtype is not settled; the generated code is the same.

## Replay

```
bash build.sh OUT            (cargo +1.95.0, codegen units 16, nothing linked)
python3 -B verify.py OUT     (the build must reproduce records.json)
python3 -B verify.py         (recheck the retained bodies against #115)
python3 -B register.py       (rewrite the shard and the evidence digests)
```

`records.json` was written with `verify.py --write` from a scratch build of the same
sources; [offline.log](offline.log) shows a second build from this packet reproducing it.
