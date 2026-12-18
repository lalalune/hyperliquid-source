// SPDX-License-Identifier: MIT
//! Independently authored helper-level candidate for #115 VA 0x276a2d0.
//! Time rendering, allocation and the native error ABI remain external.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct Context {
    pub tx_tag: u32,
    pub pad: u32,
    pub tx_index: u64,
    pub hardfork_height: u64,
    pub version: u64,
    pub hardfork_round: u64,
    pub height: u64,
    pub round: u64,
    pub next_oid: u64,
    pub next_lid: u64,
    pub next_twap_id: u64,
    pub system_nonce: u64,
    pub mac: u64,
    pub time: [u32; 3],
    pub prev_time: [u32; 3],
    pub use_system_nonce: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    Map(u32),
    Array(u32),
    Key(&'a str),
    Uint(u64),
    Nil,
    Time([u32; 3]),
    Flag(u32),
}
pub trait Writer {
    fn emit(&mut self, event: Event<'_>) -> Result<(), u64>;
}
fn key(w: &mut dyn Writer, named: bool, k: &'static str) -> Result<(), u64> {
    if named {
        w.emit(Event::Key(k))?;
    }
    Ok(())
}
fn uint(w: &mut dyn Writer, named: bool, k: &'static str, v: u64) -> Result<(), u64> {
    key(w, named, k)?;
    w.emit(Event::Uint(v))
}
#[no_mangle]
#[inline(never)]
pub fn context_candidate(c: &Context, named: bool, w: &mut dyn Writer) -> Result<(), u64> {
    w.emit(if named {
        Event::Map(13)
    } else {
        Event::Array(13)
    })?;
    uint(w, named, "hardfork_height", c.hardfork_height)?;
    key(w, named, "hardfork")?;
    w.emit(if named {
        Event::Map(2)
    } else {
        Event::Array(2)
    })?;
    uint(w, named, "version", c.version)?;
    uint(w, named, "round", c.hardfork_round)?;
    uint(w, named, "height", c.height)?;
    key(w, named, "tx_index")?;
    if c.tx_tag == 1 {
        w.emit(Event::Uint(c.tx_index))?;
    } else {
        w.emit(Event::Nil)?;
    }
    uint(w, named, "round", c.round)?;
    key(w, named, "time")?;
    w.emit(Event::Time(c.time))?;
    key(w, named, "prev_time")?;
    w.emit(Event::Time(c.prev_time))?;
    uint(w, named, "next_oid", c.next_oid)?;
    uint(w, named, "next_lid", c.next_lid)?;
    uint(w, named, "next_twap_id", c.next_twap_id)?;
    uint(w, named, "system_nonce", c.system_nonce)?;
    key(w, named, "use_system_nonce")?;
    w.emit(Event::Flag(c.use_system_nonce))?;
    uint(w, named, "mac", c.mac)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    fn input(tag: u32, v: u64, flag: u32) -> Context {
        Context {
            tx_tag: tag,
            pad: 0,
            tx_index: v,
            hardfork_height: 11,
            version: 12,
            hardfork_round: 13,
            height: 14,
            round: 15,
            next_oid: 16,
            next_lid: 17,
            next_twap_id: 18,
            system_nonce: 19,
            mac: 20,
            time: [21, 22, 23],
            prev_time: [24, 25, 26],
            use_system_nonce: flag,
        }
    }
    #[derive(Default)]
    struct Trace {
        events: Vec<Event<'static>>,
        fail: Option<usize>,
    }
    impl Writer for Trace {
        fn emit(&mut self, e: Event<'_>) -> Result<(), u64> {
            let e = match e {
                Event::Key(s) => Event::Key(match s {
                    "hardfork_height" => "hardfork_height",
                    "hardfork" => "hardfork",
                    "version" => "version",
                    "round" => "round",
                    "height" => "height",
                    "tx_index" => "tx_index",
                    "time" => "time",
                    "prev_time" => "prev_time",
                    "next_oid" => "next_oid",
                    "next_lid" => "next_lid",
                    "next_twap_id" => "next_twap_id",
                    "system_nonce" => "system_nonce",
                    "use_system_nonce" => "use_system_nonce",
                    "mac" => "mac",
                    _ => panic!("unknown key"),
                }),
                Event::Map(n) => Event::Map(n),
                Event::Array(n) => Event::Array(n),
                Event::Uint(n) => Event::Uint(n),
                Event::Nil => Event::Nil,
                Event::Time(t) => Event::Time(t),
                Event::Flag(b) => Event::Flag(b),
            };
            self.events.push(e);
            if self.fail == Some(self.events.len() - 1) {
                Err(0x123456789abcdef0)
            } else {
                Ok(())
            }
        }
    }
    fn expected(c: &Context, named: bool) -> Vec<Event<'static>> {
        use Event::*;
        let tx = if c.tx_tag == 1 { Uint(c.tx_index) } else { Nil };
        if named {
            vec![
                Map(13),
                Key("hardfork_height"),
                Uint(11),
                Key("hardfork"),
                Map(2),
                Key("version"),
                Uint(12),
                Key("round"),
                Uint(13),
                Key("height"),
                Uint(14),
                Key("tx_index"),
                tx,
                Key("round"),
                Uint(15),
                Key("time"),
                Time([21, 22, 23]),
                Key("prev_time"),
                Time([24, 25, 26]),
                Key("next_oid"),
                Uint(16),
                Key("next_lid"),
                Uint(17),
                Key("next_twap_id"),
                Uint(18),
                Key("system_nonce"),
                Uint(19),
                Key("use_system_nonce"),
                Flag(c.use_system_nonce),
                Key("mac"),
                Uint(20),
            ]
        } else {
            vec![
                Array(13),
                Uint(11),
                Array(2),
                Uint(12),
                Uint(13),
                Uint(14),
                tx,
                Uint(15),
                Time([21, 22, 23]),
                Time([24, 25, 26]),
                Uint(16),
                Uint(17),
                Uint(18),
                Uint(19),
                Flag(c.use_system_nonce),
                Uint(20),
            ]
        }
    }
    #[test]
    fn native_offsets() {
        assert_eq!(size_of::<Context>(), 128);
        assert_eq!(offset_of!(Context, tx_index), 8);
        assert_eq!(offset_of!(Context, hardfork_height), 16);
        assert_eq!(offset_of!(Context, version), 24);
        assert_eq!(offset_of!(Context, hardfork_round), 32);
        assert_eq!(offset_of!(Context, height), 40);
        assert_eq!(offset_of!(Context, round), 48);
        assert_eq!(offset_of!(Context, next_oid), 56);
        assert_eq!(offset_of!(Context, next_lid), 64);
        assert_eq!(offset_of!(Context, next_twap_id), 72);
        assert_eq!(offset_of!(Context, system_nonce), 80);
        assert_eq!(offset_of!(Context, mac), 88);
        assert_eq!(offset_of!(Context, time), 96);
        assert_eq!(offset_of!(Context, prev_time), 108);
        assert_eq!(offset_of!(Context, use_system_nonce), 120);
    }
    #[test]
    fn complete_traces_and_every_failure() {
        for named in [false, true] {
            for tag in [0, 1, 2, u32::MAX] {
                for v in [
                    0,
                    127,
                    128,
                    255,
                    256,
                    65535,
                    65536,
                    u32::MAX as u64,
                    u32::MAX as u64 + 1,
                    u64::MAX,
                ] {
                    for flag in [0, 1] {
                        let c = input(tag, v, flag);
                        let want = expected(&c, named);
                        let mut t = Trace::default();
                        assert_eq!(context_candidate(&c, named, &mut t), Ok(()));
                        assert_eq!(t.events, want);
                        for fail in 0..want.len() {
                            let mut t = Trace {
                                events: vec![],
                                fail: Some(fail),
                            };
                            assert_eq!(
                                context_candidate(&c, named, &mut t),
                                Err(0x123456789abcdef0)
                            );
                            assert_eq!(t.events, want[..=fail]);
                        }
                    }
                }
            }
        }
    }
    // Concrete MessagePack sink for scalar/framing checks; times are supplied
    // fixture strings, explicitly not an implementation of native chrono rendering.
    struct Wire(Vec<u8>);
    impl Writer for Wire {
        fn emit(&mut self, e: Event<'_>) -> Result<(), u64> {
            match e {
                Event::Map(n) => self.0.push(0x80 + n as u8),
                Event::Array(n) => self.0.push(0x90 + n as u8),
                Event::Key(s) => {
                    self.0.push(0xa0 + s.len() as u8);
                    self.0.extend(s.bytes());
                }
                Event::Uint(n) => {
                    if n < 128 {
                        self.0.push(n as u8)
                    } else if n <= 255 {
                        self.0.extend([0xcc, n as u8]);
                    } else if n <= 65535 {
                        self.0.push(0xcd);
                        self.0.extend((n as u16).to_be_bytes());
                    } else if n <= u32::MAX as u64 {
                        self.0.push(0xce);
                        self.0.extend((n as u32).to_be_bytes());
                    } else {
                        self.0.push(0xcf);
                        self.0.extend(n.to_be_bytes());
                    }
                }
                Event::Nil => self.0.push(0xc0),
                Event::Time(t) => self.0.extend(if t[0] == 21 { b"\xa1A" } else { b"\xa1B" }),
                Event::Flag(b) => {
                    assert!(b <= 1);
                    self.0.push(0xc2 | b as u8);
                }
            }
            Ok(())
        }
    }
    #[test]
    fn tuple_wire_boundaries() {
        for (v, hex) in [
            (0, "00"),
            (127, "7f"),
            (128, "cc80"),
            (255, "ccff"),
            (256, "cd0100"),
            (65535, "cdffff"),
            (65536, "ce00010000"),
            (u32::MAX as u64, "ceffffffff"),
            (u32::MAX as u64 + 1, "cf0000000100000000"),
            (u64::MAX, "cfffffffffffffffff"),
        ] {
            let mut w = Wire(vec![]);
            context_candidate(&input(1, v, 1), false, &mut w).unwrap();
            let got = w.0.iter().map(|b| format!("{b:02x}")).collect::<String>();
            assert_eq!(got, format!("9d0b920c0d0e{hex}0fa141a14210111213c314"));
        }
        let mut w = Wire(vec![]);
        context_candidate(&input(0, 99, 0), false, &mut w).unwrap();
        assert_eq!(
            w.0,
            vec![
                0x9d, 11, 0x92, 12, 13, 14, 0xc0, 15, 0xa1, b'A', 0xa1, b'B', 16, 17, 18, 19, 0xc2,
                20
            ]
        );
    }
}
