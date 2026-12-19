# RE-002 node 115: rust-alloc owner corrections 6 (std impl tagged alloc, alloc Drop impl tagged std)

Lead review for issue 11390. After corrections 5, a scan of every node 115 window left three whose `dependency` tag
contradicts the crate that defines the item in their own recorded symbol. This packet retags them. No extent, body,
relocation, label or credit count changes; the windows stay registered and compared. Only the per-dependency split moves:
216 bytes rust-alloc to rust-std, 161 bytes rust-std to rust-alloc.

### Rule

A window belongs to the crate that defines the function item its recorded symbol names (RE-002-node115-alloc-owner-corrections-2).

| Window | Bytes | Was | Now | Why |
| --- | ---: | --- | --- | --- |
| `node115-coll-w12-5ca8b10` (`0x5ca8b10`) | 108 | rust-alloc | rust-std | v0 trait impl `Xs9_` whose impl path is `std::io::impls`: `<Vec<u8> as std::io::Write>::write_all`. alloc cannot name `std::io::Write`, so the impl is in std. |
| `node115-coll-w12-5ca92d0` (`0x5ca92d0`) | 108 | rust-alloc | rust-std | Same symbol, second codegen-unit copy. |
| `node115-vc13-rayon-4591c30` (`0x4591c30`) | 161 | rust-std | rust-alloc | Legacy symbol `<alloc::collections::linked_list::LinkedList<T,A> as core::ops::Drop>::drop`. The impl is written in alloc (`linked_list.rs`); the rayon census tags every sysroot record rust-std. |

Observed: the labels and extents above, and the registry tags before and after, in [offline.log](offline.log).
Inferred: the defining crate from the symbol path. Not checked here: the bytes (already compared by the packets that
registered them).

`correct.py --scan` finds rust-alloc windows with a v0 impl path in std, and rust-core/rust-std windows with a legacy
symbol `<alloc::... as core::...>` outside drop glue. Before `--apply` it printed exactly these three; it now prints
nothing. The corrections 5 scan also stays empty. Three legacy `FnOnce::call_once` shims tagged rust-alloc are left
alone: their symbol does not say which crate holds the closure.

### Reproduce

    python3 research/work-items/RE-002-node115-alloc-owner-corrections-6/correct.py --scan
    python3 research/work-items/RE-002-node115-alloc-owner-corrections-6/correct.py
    python3 tools/run_tests.py --only tests/test_alloc_owner_corrections_6_115.py
