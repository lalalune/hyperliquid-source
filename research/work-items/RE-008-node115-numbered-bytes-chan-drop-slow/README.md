# RE-008 · #3926 · Arc<Chan<Numbered<Bytes>>>::drop_slow (0x5a8b950)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One whole #115 FDE, 0x5a8b950..0x5a8ba98 (328 B), is equal outside its 8 relocation fields
(296/296 non-relocation bytes; 303/328 raw) and equal in full after S + A - P with each field
linked to the #115 destination of its role. Newly registered: no window covered this extent on
origin/main before this packet.

The function is `alloc::sync::Arc<tokio::sync::mpsc::chan::Chan<Numbered<Bytes>, unbounded::Semaphore>>::drop_slow`
as built by the UNCHANGED sources of
[batch 17](../RE-008-node115-consensus-identity-batch-17/README.md) (`messages.rs`, `channels.rs`),
build `ends` (messages crate 2 codegen units, channels crate 2), rustc 1.95.0, tokio 1.53.1 from
`src/net-utils/vendor`. Batch 17 had not compared this symbol. `Numbered<T>` is the batch-15
`repr(C)` `(NonZeroU32, u64, T)`; its `NonZeroU32` niche is what the `Option<Read<T>>` test on
the popped value checks (`test eax,eax` before the `Arc<Vec<u8>>` release), and the 32-value block
of 24-byte values is freed with size 0x320 (checked by `blocks()`).

| Relocation role | #115 destination |
|---|---|
| `Arc<Vec<u8>>::drop_slow` (GOT, twice) | slot 0x64e4cb8 -> 0x5a8e7c0 |
| `list::Rx<T>::pop` | 0x5819b20 |
| `_rjem_sdallocx` (GOT, three times) | slot 0x64df4a0 |
| `_Unwind_Resume` | 0x63f0a50 |
| `panic_in_cleanup` (GOT) | slot 0x64df4c0 |

The destinations are read from #115 (the role table in [verify.py](verify.py) names the only address each
rebuilt symbol may stand for); the bytes outside those fields come from the compiler.

## Owner

Component consensus, dependency rust-alloc, as for the batch-15 channel `drop_slow` windows.
Node #115 reaches 0x5a8b950 only through GOT slot 0x64e4cb0. Its users include 0x2dde540 (consensus
counted-sender drop, registered as a differing-callee copy of 0x2dddc40), 0x2dde4b0, 0x2a95480 and the
three copies of a 176-byte consensus peer record drop (0x24b4d50, 0x2781e60, 0x230eae0, not yet matched);
`verify.py` checks each of them. No static call path from 0x5a8b950 reaches the
[consensus closure](../RE-008-node115-consensus-closure/README.md): the chain goes through indirect calls,
so the owner rests on these users and on the batch-15 payload model, not on a closure path.

## Evidence

- [verify.py](verify.py): builds twice in a temporary directory under `work/`, picks the one symbol whose
  bytes match, links its fields, flips each of the 328 target bytes as a corruption control, and checks
  [records.json](records.json) and [rebuilt.hex](rebuilt.hex) (the unlinked rebuilt body).
- [offline.log](offline.log): toolchain and the output of `python3 -B verify.py`.

No execution of #115, no networking. Unknown: the real Rust names of `Numbered` and `Bytes`
(the batch-15 model names are used).
