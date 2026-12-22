# RE-008: drop glue of the listener bind_once future (3 windows, 105 B)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The ELF is read, never executed.

## Result

Three 35-byte functions of one shape (body digest 93f193f983) match a rustc 1.95.0 build of
`core::ptr::drop_in_place::<net_utils::tcp::incoming::Listener::bind_once::{{closure}}>`
compiled from the repository source `src/net-utils/src/tcp/incoming.rs` (tokio 1.53.1):
every non-relocation byte is equal (31 of 31 per window), and the one relocation field
(the tail jump to `drop_in_place::<io::Error>`) decodes in each copy to a 209-byte io::Error drop
(0x2ab0780, 0x2c96c90, 0x5a4b8f0).

| window | caller site | caller |
|---|---|---|
| 0x2ac88f0..0x2ac8913 | 0x2a64614 | 0x2a64130, registered as the listener bind poll |
| 0x2cab610..0x2cab633 | 0x2b90a79 | second instance |
| 0x5a5ba20..0x5a5ba43 | 0x5a5f5d6 | third instance |

Registered under component transport with dependency rust-core (compiler drop glue of a
net_utils type, the same tagging as the other net_utils listener drops such as 0x2abccf0).

## Observations (from offline.log)

- Each body tests the outer future state byte at +0x88 == 3, the TcpListener::bind future state
  at +0x80 == 3, and the u16 tag of the ready `io::Result<option::IntoIter<SocketAddr>>` at +0x60 == 3
  (Err; Option of SocketAddr uses tags 0..2), then tail-jumps to the io::Error drop with rdi+0x68.
- verify.py --build rebuilds the harness and reproduces bodies.bin; both controls lose all 3 windows.

## Inferences

- The 0x20 bytes before the bind future hold the SocketAddr that bind_once keeps across the await
  for `requested_port: address.port()`. A probe outer future without the live address placed the
  states at +0x68/+0x60/+0x40 instead (not committed; recorded here as a negative result).
- The out-of-line io::Error drop needs a second never-inlined user of `drop_in_place::<io::Error>`
  (control 1); without a polled listen future rustc inlines the drop (control 2). These are build
  devices, not claims about the node.

## Reproduce

    python3 -B research/work-items/RE-008-node115-bind-once-drop/verify.py            # committed bodies
    python3 -B research/work-items/RE-008-node115-bind-once-drop/verify.py --build    # rebuild
    python3 -B research/work-items/RE-008-node115-bind-once-drop/verify.py --controls
