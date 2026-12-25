# RE-001 node #115: base Ipv4Addr attempt (0x26d4570)

Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component foundation (owner from the callers), found by the consensus part lane (issue 3926; the function was on consensus-p01's address-proximity list). Partial packet: one window, changes no gate. Nothing from the node is executed.

## Result (offline.log)

`0x26d4570..0x26d4659`, 233 bytes, complete FDE. The rebuilt function has the same length and every byte outside the 7 relocation fields is equal (206 raw-equal bytes). verify.py also fills each relocation field from the destination named below and requires the result to equal the #115 bytes; those destinations (GOT slot contents and call targets) are values read from #115, not produced by a link. 233 one-bit corruption controls, two fresh builds identical, and a source edit (parse the first String instead of the second) that loses the window.

## Observed

- Calls a producer through GOT 0x64e0b48 -> 0x1562670 (not identified) that returns two Strings in a 0x30-byte sret; the first String is freed at once (sdallocx through GOT 0x64df4a0 -> 0x635de30).
- If the second String is longer than 15 bytes, the error kind is 1; otherwise core::net::parser::Parser::read_ipv4_addr (0x167ccb0, registered) runs on it and must consume the whole string.
- Ok: tag byte 0 and the four address bytes at +1 (Result<Ipv4Addr, anyhow::Error>). Err: the one-byte AddrParseError kind goes to 0x2a02610, the anyhow From<E> conversion, whose box goes to +8 with tag 1.
- The second String is freed on both paths (tail jump into sdallocx on the Ok path) and in the landing pad.
- Direct callers: 0x26a1f94 and 0x26a2092, both inside the registered foundation window 0x26a1f70 (base sleep_retry, Ipv4Addr attempt).

## Inferred

Source shape: `let (_, s) = producer(); Ok(s.parse::<Ipv4Addr>()?)` returning anyhow::Result<Ipv4Addr>. The producer is a stand-in in its own crate (`source/dep`); only its signature reaches this code.
0x2a02610 is registered as an FDE twin labelled From<chrono::ParseError> for anyhow::Error. Here it is called with an AddrParseError kind; one-byte error types give the same body apart from the vtable, so that label may name a twin. Not checked here.

## Build devices (source/)

- The producer is defined in a separate crate: as an `extern "Rust"` declaration its sret buffer escapes and LLVM does not turn the final sdallocx into a tail jump (seen in a trial build outside this packet; not logged here).
- Cargo, release profile, ThinLTO, 16 codegen units, overflow checks, anyhow 1.0.86 from `src/node115-base/vendor`; the global allocator calls jemalloc sdallocx with the size (copied from RE-008-node115-block-msg-drop-2df91e0).

## Reproduce

    python3 research/work-items/RE-001-node115-ipv4-attempt-26d4570/verify.py
