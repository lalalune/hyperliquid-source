use node115_latency_ema_projection::{line::*, Row, Tracker, Trackers};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const NOW: Stamp = [42, 86399, 999999999];
const OLD: Period = Period {
    date: 41,
    hourly: 1,
    hour: 22,
};
const NEW: Period = Period {
    date: 42,
    hourly: 1,
    hour: 23,
};

#[derive(Default)]
struct Trace {
    events: String,
    rotate: bool,
    fail: bool,
    global: bool,
    disable: bool,
    output: Vec<u8>,
}
impl Tokens for Trace {
    fn time(&mut self, t: Stamp, out: &mut Vec<u8>) -> Option<()> {
        assert_eq!(t, NOW);
        self.events.push('T');
        out.extend_from_slice(b"\"T\"");
        (!self.fail).then_some(())
    }
    fn finite(&mut self, v: f64, out: &mut Vec<u8>) {
        out.extend_from_slice(if v.to_bits() == (-0f64).to_bits() {
            b"-0"
        } else {
            b"1"
        });
    }
}
impl Effects<u8> for Trace {
    type Path = u8;
    fn now(&mut self) -> Stamp {
        self.events.push('N');
        NOW
    }
    fn rotate(&mut self, p: Period, t: Stamp) -> Option<(Period, u8)> {
        assert_eq!((p, t), (OLD, NOW));
        self.events.push('R');
        self.rotate.then_some((NEW, 7))
    }
    fn open(&mut self, p: u8) -> Option<u8> {
        self.events.push('O');
        Some(p)
    }
    fn write(&mut self, h: &mut Option<u8>, t: Stamp, line: &[u8]) {
        assert_eq!(t, NOW);
        assert_eq!(*h, Some(if self.rotate { 7 } else { 3 }));
        self.events.push('W');
        self.output.extend_from_slice(line);
        if self.disable {
            *h = None;
        }
    }
    fn flush_enabled(&mut self) -> bool {
        self.events.push('G');
        self.global
    }
    fn flush(&mut self, h: &mut u8) {
        assert_eq!(*h, if self.rotate { 7 } else { 3 });
        self.events.push('F');
    }
}

#[test]
fn normal_paths() {
    for bits in 0..64 {
        let flag = |n: u32| bits & (1i32 << n) != 0;
        let mut w = Writer {
            handle: flag(0).then_some(3),
            period: OLD,
            last: [0; 3],
            flush: flag(1),
        };
        let mut io = Trace {
            global: flag(2),
            rotate: flag(3),
            fail: flag(4),
            disable: flag(5),
            ..Trace::default()
        };
        assert_eq!(w.consume(Rows::Small(VecDeque::new()), &mut io), NOW);
        if !flag(0) {
            assert_eq!((w.last, w.period, io.events.as_str()), ([0; 3], OLD, "NR"));
            continue;
        }
        assert_eq!(w.last, NOW);
        assert_eq!(w.period, if flag(3) { NEW } else { OLD });
        let mut events = String::from("NR");
        if flag(3) {
            events.push('O');
        }
        events.push('T');
        if !flag(4) {
            events.push('W');
            assert_eq!(io.output, b"[\"T\",[]]\n");
        }
        if flag(1) {
            events.push('G');
            if flag(2) && (flag(4) || !flag(5)) {
                events.push('F');
            }
        }
        assert_eq!(io.events, events);
    }
}

#[test]
fn post_filter_storage_and_output() {
    let keys: BTreeSet<_> = (0..=255u8).rev().map(|i| [i; 20]).collect();
    for count in [0, 1, 20, 21, 63, 64, 65, 256] {
        let mut tree = BTreeMap::new();
        for &k in keys.iter().take(count) {
            tree.insert(
                k,
                Tracker {
                    prefix: [0; 16],
                    numerator: 1.,
                    denominator: 1.,
                    tail: [0; 72],
                },
            );
        }
        let rows = Trackers::Tree(tree).build_rows(&keys).unwrap();
        assert_eq!(matches!(rows, Rows::Small(_)), count <= 64);
        let expected = keys
            .iter()
            .take(count)
            .map(|k| format!("[\"0x{}\",1]", format!("{:02x}", k[0]).repeat(20)))
            .collect::<Vec<_>>()
            .join(",");
        let bytes = rows.line(NOW, &mut Trace::default()).unwrap();
        assert_eq!(bytes, format!("[\"T\",[{expected}]]\n").as_bytes());
        if count == 256 {
            println!(
                "fixture {}",
                String::from_utf8(bytes).unwrap().escape_default()
            );
        }
    }
}

#[test]
fn wrapped_pairs_preserve_key_order_and_value_classes() {
    let mut q = VecDeque::with_capacity(4);
    for i in 0..4 {
        q.push_back(Row {
            key: [i; 20],
            value: f64::NAN,
        });
    }
    q.pop_front();
    q[1].value = f64::INFINITY;
    q[2].value = f64::NEG_INFINITY;
    q.push_back(Row {
        key: core::array::from_fn(|i| i as u8),
        value: -0.,
    });
    assert!(!q.as_slices().1.is_empty());
    let bytes = Rows::Small(q).line(NOW, &mut Trace::default()).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert_eq!(text.matches(",null]").count(), 3);
    assert!(text.ends_with("[\"0x000102030405060708090a0b0c0d0e0f10111213\",-0]]]\n"));
}
