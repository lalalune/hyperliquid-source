# RE-008 · #3926 · tokio list::Tx<PeerView>::push (0x581aeb0)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One whole #115 FDE, 0x581aeb0..0x581b0b5 (517 B), is equal outside its 8 relocation fields (492 raw-equal
bytes) and equal in full after S + A - P with each field linked to the #115 destination of its role.
Newly registered: no window covered this extent on origin/main before this packet.

The body comes from the UNCHANGED sources of
[batch 15](../RE-008-node115-consensus-identity-batch-15/README.md), build `receivers` (messages crate 3
codegen units, channels crate 2), rustc 1.95.0, tokio 1.53.1 from `src/net-utils/vendor`. Batch 15 had not
compared this symbol; it was found by sweeping the batch builds for functions of part lists that still had no
window. `PeerView` is the batch-15 176-byte payload (block size 32 x 176 + 32).

Relocation roles: `_rjem_malloc`, `memcpy`, `handle_alloc_error` and `panic_const_add_overflow` through GOT
slots, the panic `Location` at 0x64b68e0, `drop_in_place::<PeerView>` 0x57e3bb0 (registered as
node115-fp-consensus-57e3bb0), `_Unwind_Resume` and `panic_in_cleanup`. The destinations are read from #115
(the role table in [verify.py](verify.py)); the bytes outside the fields come from the compiler. The
`Location` is checked as data: file-name length 66, line 361, column 36, which is
`self.header.start_index + BLOCK_CAP` in tokio 1.53.1 `src/sync/mpsc/block.rs` (`Block::grow`, inlined).
The other 517-byte push in the same build (payload `Message`, `memmove` and `drop Message` roles) is rejected
by the role check, so the pick is unique.

## Owner

Component consensus (the payload is the consensus `PeerView` of batch 15), dependency vendored-crates: the
code is tokio `list::Tx::push`, so it is not first-party credit. Its one direct call is at 0x4dff6aa
(`call rel32`, checked by `verify.py`); the function containing that call has no window yet.

## Evidence

- [verify.py](verify.py): builds twice, picks the one symbol whose bytes and roles match, links its fields,
  flips every target byte as a corruption control, and checks [records.json](records.json) and
  [bodies.bin](bodies.bin) (the unlinked rebuilt body).
- [offline.log](offline.log): toolchain and the output of `python3 -B verify.py`.

No execution of #115, no networking. Unknown: the real Rust name of `PeerView`.
