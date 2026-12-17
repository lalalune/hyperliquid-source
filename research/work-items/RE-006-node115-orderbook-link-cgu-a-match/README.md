# RE-006: what makes the node #115 cgu_a `Slab::link` twins differ from the matched cgu_b twins?

- Component ID: `orderbook` (acceptance issue 3915, task RE-006)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Reference commit: `origin/main @ 4f4e93fdd6`
- Claim status: observation (byte comparison) for the two windows; the cause is an inference backed by
  the control below. No gate is requested.
- Scope: the complete FDEs `0x23cd2d0` and `0x23cd700`. This answers the open question of
  `RE-006-node115-link-cgu-a-twins`.

## Result

**2 windows / 2,122 B, complete FDEs, 0 non-relocation differences, 1,950 / 2,122 B raw-equal.**
First-party, rustc 1.95.0, workspace ThinLTO.

| Target FDE | Size | Event size | Only direct caller |
|---|---:|---:|---|
| `0x23cd2d0` | 1,061 | 0x2b8 | `0x23ebea0` |
| `0x23cd700` | 1,061 | 0x2c8 | `0x23f0a80` |

The routine is the same source as cgu_b (`link.rs` in `RE-006-node115-orderbook-ws-thinlto`): raise the
running total, emit the New diff with the oid of the order ahead, set the order's links, store it in the
slab, relink its neighbours or the level ends, then raise the level size and count.

## Cause

Only the model of the event's destructor changes. The base harness drops some event payloads through
functions that receive the payload's address. Here every payload destructor passes a plain value.

1. LLVM then infers that the event's drop glue does not capture its argument.
2. So the order drop on the event's unwind path is marked `tail`; the two order drops of stack
   temporaries are not.
3. SimplifyCFG does not merge calls whose `tail` markers differ. Each landing pad keeps its own
   `order + 0x20`, as in cgu_a. In cgu_b the calls are merged and the address is computed at entry.

This was found by replaying the ThinLTO pipeline on the harness's IR with rustc's own LLVM. Those replays
were diagnostic; the windows come only from compiled Rust.

## Files

- `overlay/ext/src/lib.rs`: the one changed file. The rest is the `ws-thinlto` harness, whose digests
  are checked against that packet's manifest before each build.
- `census.py`, `windows.json`, `bodies.bin`, `offline.log`, `MANIFEST.sha256`.

## Limitations

- The event payload types are a model. The match shows that the drop glue does not capture its argument,
  not which types the events hold. The event drop glue itself (`0x2429fd0`, `0x242b530`, 1,197 B) is
  not reconstructed here.
- Call targets and other relocation fields are masked, not proven.
- Static analysis only. The node binary was not executed.

## Commands

```sh
N=research/work-items/RE-006-node115-orderbook-link-cgu-a-match
python3 $N/census.py --verify --rebuild --control
python3 -m unittest tests.test_orderbook_link_cgu_a_match_115 -v
(cd $N && sha256sum -c MANIFEST.sha256)
```

`--control` builds the harness without the overlay and requires that neither target matches while both
cgu_b twins still do.
