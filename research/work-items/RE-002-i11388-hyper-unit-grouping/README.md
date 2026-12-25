# RE-002 · Four hyper client functions matched by reading #115's codegen units (#11388)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically. Neither it nor the built probe is executed.

## Result

Four of the 13 open `z_forks/hyper-fork` Location functions are now equal outside relocation fields
(47,233 B, 43,629 B raw-equal). Source: published hyper 0.14.16 with the known fork patch, hyper-tls 0.5.0.

| FDE | Bytes | Function | Build |
|---|---:|---|---|
| `0x15c5390` | 11,698 | `Client::retryably_send_request` poll, first consumer | `send-a` |
| `0x1737fc0` | 12,868 | same function, second consumer | `send-b` |
| `0x15b1340` | 11,321 | `<Pin<P> as Future>::poll` of the `connect_to` future, first consumer | `connect-a` |
| `0x16f7ec0` | 11,346 | same function, second consumer | `connect-b` |

So these functions contain no source change beyond the known patch. Attribution: upstream code, vendored
(`dependency = "vendored-crates"`), no first-party credit and no gate change. Open now: 9 hyper functions
(96,623 B). The last open function of the reth forks, `0x2a1fd20`, was matched meanwhile by
`RE-011-node115-evm-rpc-identity-batch-19`.

References of the four bodies (census.json): 465 callees equal; 57 callee references whose own body differs in
these builds, all listed by `census.py` next to the label of the registered #115 window; 60 allocator calls and
the unwinder, which the consumer objects do not contain. Compiler data is equal at every reference except one
constant (below). The exception tables have the same number of call sites (101, 104, 128, 135) and the same landing pad and
action for every call.

## How the match was found

* **Observation.** rustc emits the functions of one codegen unit in order of their symbol names. The order of the
  #115 functions around each target therefore shows which modules shared its unit.
* **Method.** The earlier sweeps varied the number of units at random. Here every module of the consumer gets
  twelve extra generic functions (`__hlpad`), which puts it in a unit of its own; only the modules seen next to the
  target in #115 stay unpadded and share a unit (`harness/build.sh`). Which callees are inlined depends on that
  sharing. Padding and unit counts are properties of this harness, not claims about the node's build files.
* The `h2` package needs 8 units for the two `retryably_send_request` bodies and 12 for the two `connect_to`
  bodies. With 10 or 12 units, `0x15c5390` differs in one call (`RecvStream::is_end_stream`). No single
  count tried here gives both, so the unit count of h2 in #115 is not established.

## tokio-util is not newer than 0.7.11 on this path

The `connect_to` bodies inline `h2::codec::FramedRead::set_max_frame_size`. tokio-util 0.7.20 computes an adjusted
frame length there (112 B more code); #115 does not have it. With 0.7.11 both bodies are equal. 0.7.11 is also the
version of `RE-002-node115-dep-vendored-crates-tokio-util-proof`. Versions below 0.7.11 were not tried.

## Seven fork files were reformatted (locations.py, locations.json)

All 12 fork Locations in `body/body.rs`, `common/buf.rs`, `common/exec.rs`, `common/lazy.rs`, `error.rs`,
`service/oneshot.rs` and `upgrade.rs` miss their operation in the published text and hit it exactly after rustfmt
with `max_width=120, use_small_heuristics=Max, imports_granularity=Crate`. This explains those line shifts without a source change.
The other 262 Locations are listed with the text of the published form plus the patch. One of them,
`client/connect/http.rs:280:27`, points at an empty line there: it lies in the connector lines the fork rewrote, and the
patch we use does not reproduce those lines. Inference: the fork's owner used this configuration; the setting of any
other rustfmt option is unknown.

## One constant differs by build identity

`0x15c5390` and `0x1737fc0` compare a source error's `type_id` with the 16 bytes at `0x4559e0`. Observation: the
`type_id` slots of the three #115 `CheckoutIsClosedError` tables load the same constant (`census.py` checks this).
The hyper source has one such search here, in the inlined `connection_for`: `err.find_source::<CheckoutIsClosedError>()`. Inference: ours is
the TypeId of the same type; it depends on the crate's build identity, so it differs in every rebuild.

## Still open

* `0x173be30` (`ClientTask::poll`, 5,484 B): with `client_client, h2_client, fu.fns, h1_encode, exec, fu.ready,
  fu.fpoll` unpadded the rebuild has 5,619 B. #115 inlines `Map<Pin<Box<PipeToSendStream>>, _>::poll` at its call and
  also has it out of line at `0x16d79c0`; the rebuild calls it (inline cost 1,235, limit 250). Eight builds that place
  the two `Map` types differently gave 5,619, 5,522, 4,860 and 4,783 B.
* `0x1723760` (`IdleTask::poll`, 2,226 B): 2,469 B with the pool module, `Select`, `Vec` and `Option` unpadded. #115
  calls `drop_in_place::<Idle<PoolClient>>` (`0x171b3b0`) and `0x16d66a0` (not identified); the rebuild calls the
  `PoolClient` drop and a tuple drop instead.
* `0x14ddb10` and the third consumer (`0x2a9a390`, `0x2b05410`, `0x2b0b1c0`, `0x2b0cc50`, `0x2b43290`, `0x2b73c20`)
  were not tried with this method. The third consumer is one large unit that also holds hyper 0.14.29 server code.

## Reproduce

VENDOR is a directory of the unpacked published packages named in packages.tsv (name, version, registry checksum);
none of their source is in this packet. rustc 1.95.0, rustfmt of nightly-2025-03-01.

    p=research/work-items/RE-002-i11388-hyper-unit-grouping
    bash $p/harness/build.sh VENDOR WORK
    python3 $p/census.py --generate WORK
    python3 $p/census.py --self-test
    python3 $p/locations.py FORK_SRC

The matcher is the one of `RE-002-i3922-hyper-fork-cg17-extras`. The self-test changes one byte of code, drops one
relocation and shifts the target for each function; all 12 changed copies are refused.
All output is in [offline.log](offline.log). License of the compared packages: MIT, or MIT OR Apache-2.0.
