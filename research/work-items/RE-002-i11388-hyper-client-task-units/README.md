# RE-002 · hyper client dispatcher, ClientTask and IdleTask of the private fork matched (#11388)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically. Neither it nor the built probe is executed.

## Result

Four more functions are equal outside relocation fields (25,341 B, 22,754 B raw-equal).

| FDE | Bytes | Function | Package | Build |
|---|---:|---|---|---|
| `0x14ddb10` | 17,202 | `proto::h1::dispatch::Dispatcher::poll_loop` | hyper 0.14.16 (node fork) | `poll-loop` |
| `0x173be30` | 5,484 | `proto::h2::client::ClientTask::poll` | hyper 0.14.16 (node fork) | `client-task` |
| `0x1723760` | 2,226 | `client::pool::IdleTask::poll` | hyper 0.14.16 (node fork) | `idle-task` |
| `0x16d66a0` | 429 | `RawTable<((Scheme, Authority), Vec<Idle<_>>)>::erase` | hashbrown of the rustc 1.95.0 sysroot | `idle-task` |

The first three were open `z_forks/hyper-fork` Location functions (24,912 B). They contain no source change beyond the
patch already on main. `0x16d66a0` had no name before; it has no fork Location and does not count in the fork audit.
Attribution: upstream code (`vendored-crates`, `rust-std`), no first-party credit, no gate change.
Six hyper functions stay open (71,711 B), all in the third consumer.

References of the four bodies (census.json): 265 callees equal, 74 callee references whose own body differs in these
builds (listed by `census.py` with the label of the registered #115 window), 22 callees and 12 data references outside
the compared objects. All data that the objects do contain is equal. The exception tables have the same number of call
sites (145, 55, 21, 7) and the same landing pad and action for every call.

## How the matches were found

The method is that of `RE-002-i11388-hyper-unit-grouping`: the order of the #115 functions shows which modules shared a
codegen unit, and padding functions (26 per module here) keep all other modules out of it. Each function needed
one more fact about the layout:

* **`poll_loop`.** `hyper::body::take_full_data` must not be in the dispatcher's unit. It is padded here, and
  the harness adds a stand-in function `__boxed` to `hyper::error`.
* **`ClientTask::poll`.** #115 inlines the `io::Error` drop in `drop_in_place::<h2::Error>` (`0x1732180`). That needs a unit
  in which it has one user. A small module (`user=4`) takes the leftover drop functions that rustc merges
  last. `user=5` also matches, `user=3` does not.
* **`IdleTask::poll`.** The instances `Arc::drop_slow` (`0x15c2fc0`) and `RawTable::reserve_rehash` lie among the functions of
  the first consumer: rustc reuses an `#[inline(never)]` instance of an upstream crate. The second consumer therefore has
  only one user of the tuple drop, `RawTable::erase`. The harness models this with a crate `up` that uses the same client
  type first. Inference: in #115 the crate of the second consumer depends on the crate of the first one.

Padding, `__boxed`, the `user=4` module, the crate `up` and the unit count of h2 (8) are properties of this harness, not claims
about the node's build files.

## Build identity

`harness/rustc_metadata.py` gives hyper, h2 and http the `-C metadata` values found by lane #11389 (PR #20784), with
itoa 1.0.11 and socket2 0.4.10 in the lock, so that TypeId constants are those of #115.

## Still open

`0x2a9a390`, `0x2b05410`, `0x2b0b1c0`, `0x2b0cc50`, `0x2b43290` and `0x2b73c20`. #115 has them in one large unit
(about `0x2a90000..0x2b7a000`) together with hyper 0.14.29 server code, first-party code, tokio tasks and serde. One trial
with the whole consumer in one unit, with and without the crate `up`, matched none of them. hyper 0.14.29 was not in it.

## Reproduce

VENDOR is a directory of the unpacked published packages named in packages.tsv (name, version, registry checksum);
none of their source is in this packet. rustc 1.95.0.

    p=research/work-items/RE-002-i11388-hyper-client-task-units
    bash $p/harness/build.sh VENDOR WORK
    python3 $p/census.py --generate WORK
    python3 $p/census.py --self-test

The matcher is the one of `RE-002-i3922-hyper-fork-cg17-extras`. The self-test changes one byte of code, drops one
relocation and shifts the target for each function; all 12 changed copies are refused.
All output is in [offline.log](offline.log). License of the compared packages: MIT, or MIT OR Apache-2.0.
