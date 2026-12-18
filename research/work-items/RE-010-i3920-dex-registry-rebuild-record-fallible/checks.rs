use record_fallible::{
    DisabledState,
    fallible::{Fields, SUCCESS, Sink, serialize},
};
#[derive(Default)]
struct Probe {
    flag: u8,
    log: Vec<String>,
    fail: Option<usize>,
    forced: Option<[u64; 3]>,
    change: Option<(usize, u8)>,
}
impl Probe {
    fn call(&mut self, label: String, aggregate: bool) -> [u64; 3] {
        let k = self.log.len();
        self.log.push(label);
        if let Some((at, flag)) = self.change {
            if at == k {
                self.flag = flag;
            }
        }
        if self.fail == Some(k) {
            if let Some(words) = self.forced {
                return words;
            }
            [
                0x1000 * (k as u64 + 1) + 0x11,
                0xe0 + k as u64,
                0xf0 + k as u64,
            ]
        } else {
            [if aggregate { SUCCESS } else { 2 }, 0xdead, 0xbeef]
        }
    }
    fn pair(&mut self, label: String) -> [u64; 2] {
        let v = self.call(label, false);
        [v[0], v[1]]
    }
}
impl Sink for Probe {
    fn flag(&self) -> u8 {
        self.flag
    }
    fn header(&mut self, map: bool, n: u64) -> [u64; 2] {
        self.pair(format!(
            "header_flag_{}:0x{n:x}",
            if map { "nonzero" } else { "zero" }
        ))
    }
    fn text(&mut self, v: &'static str) -> [u64; 2] {
        self.pair(format!("str:{v}"))
    }
    fn timestamp(&mut self, v: &[u8; 12]) -> [u64; 3] {
        self.call(format!("time:0x{:x}", v[0]), true)
    }
    fn unsigned(&mut self, v: u64) -> [u64; 2] {
        self.pair(format!("u64:0x{v:x}"))
    }
    fn byte(&mut self, v: u8) -> [u64; 3] {
        self.call(format!("u8:0x{v:x}"), true)
    }
}
fn fields(tag: usize, n: u64, m: u8) -> Fields {
    Fields {
        reserve: n,
        settlement: [8; 12],
        deployment: [20; 12],
        disabled: [
            DisabledState::Na,
            DisabledState::UserDisabled,
            DisabledState::ValidatorDisabled,
            DisabledState::M,
        ][tag],
        m,
    }
}
fn number(s: &str) -> u64 {
    if let Some(x) = s.strip_prefix("0x") {
        u64::from_str_radix(x, 16).unwrap()
    } else {
        s.parse().unwrap()
    }
}
#[test]
fn retained_target_vectors() {
    let corpus = std::fs::read_to_string(concat!(
        env!("REPO_ROOT"),
        "/research/work-items/RE-007-hip3-disabled-state-codec-115/record-cases.tsv"
    ))
    .unwrap();
    let mut count = 0;
    for line in corpus.lines().skip(1) {
        let v: Vec<_> = line.split('\t').collect();
        if v[0] != "0x2bc06a0" {
            continue;
        }
        let mut p = Probe {
            flag: number(v[1]) as u8,
            fail: if v[5] == "-" {
                None
            } else {
                Some(number(v[5]) as usize)
            },
            ..Probe::default()
        };
        let result = serialize(
            &fields(number(v[2]) as usize, number(v[3]), number(v[4]) as u8),
            &mut p,
        );
        let words: Vec<u64> = v[6].split_whitespace().map(number).collect();
        if words.len() == 1 {
            assert_eq!(result, Ok(()));
        } else {
            assert_eq!(result, Err([words[0], words[1], words[2]]));
        }
        assert_eq!(p.log.join(","), v[7]);
        count += 1;
    }
    assert_eq!(count, 420);
}
#[test]
fn flag_reload_after_each_callback() {
    let mut failures = 0usize;
    // Static branch-site schedule: gates at 0710,075e,07ab,07ed,0878.
    // Only the fourth is nonzero; callbacks between these sites may change flag.
    for initial in 0..=255u8 {
        for replacement in [0, 1, 2, 255] {
            for at in 0..11 {
                let mut p = Probe {
                    flag: initial,
                    change: Some((at, replacement)),
                    ..Probe::default()
                };
                assert_eq!(serialize(&fields(2, u64::MAX, 255), &mut p), Ok(()));
                let mut expected = vec![format!(
                    "header_flag_{}:0x5",
                    if initial == 0 { "zero" } else { "nonzero" }
                )];
                let groups = [
                    ("last_settlement_time", "time:0x8"),
                    ("deploy_time", "time:0x14"),
                    ("n_reserve_deployments_used", "u64:0xffffffffffffffff"),
                    ("disabled_state", "str:ValidatorDisabled"),
                    ("m", "u8:0xff"),
                ];
                for (i, (key, value)) in groups.iter().enumerate() {
                    let f = if expected.len() > at {
                        replacement
                    } else {
                        initial
                    };
                    if if i == 3 { f != 0 } else { f == 1 } {
                        expected.push(format!("str:{key}"));
                    }
                    expected.push(value.to_string());
                }
                assert_eq!(
                    p.log, expected,
                    "initial={initial} replacement={replacement} at={at}"
                );
                // Every callback failure must retain exactly the prefix through that call.
                for fail in 0..p.log.len() {
                    failures += 1;
                    let mut q = Probe {
                        flag: initial,
                        change: Some((at, replacement)),
                        fail: Some(fail),
                        ..Probe::default()
                    };
                    let e = serialize(&fields(2, u64::MAX, 255), &mut q).unwrap_err();
                    assert_eq!(q.log, p.log[..=fail]);
                    let w = [
                        0x1000 * (fail as u64 + 1) + 0x11,
                        0xe0 + fail as u64,
                        0xf0 + fail as u64,
                    ];
                    let aggregate = q.log.last().unwrap().starts_with("time:")
                        || q.log.last().unwrap().starts_with("u8:");
                    assert_eq!(
                        e,
                        if aggregate {
                            w
                        } else {
                            [0x8000000000000000, w[0], w[1]]
                        }
                    );
                }
            }
        }
    }
    println!("11264 dynamic schedules; {failures} injected failure prefixes");
}

#[test]
fn exact_success_tags_and_opaque_error_boundaries() {
    let f = fields(0, 0, 0);
    let mut base = Probe {
        flag: 1,
        ..Probe::default()
    };
    assert_eq!(serialize(&f, &mut base), Ok(()));
    assert_eq!(base.log.len(), 11);
    for at in 0..11 {
        let aggregate = base.log[at].starts_with("time:") || base.log[at].starts_with("u8:");
        for first in [0, 1, 2, 3, u64::MAX, SUCCESS - 1, SUCCESS, SUCCESS + 1] {
            let words = [first, u64::MAX, 0];
            let mut p = Probe {
                flag: 1,
                fail: Some(at),
                forced: Some(words),
                ..Probe::default()
            };
            let got = serialize(&f, &mut p);
            if first == if aggregate { SUCCESS } else { 2 } {
                assert_eq!(got, Ok(()));
                assert_eq!(p.log, base.log);
            } else {
                assert_eq!(
                    got,
                    Err(if aggregate {
                        words
                    } else {
                        [0x8000000000000000, first, u64::MAX]
                    })
                );
                assert_eq!(p.log, base.log[..=at]);
            }
        }
    }
}
