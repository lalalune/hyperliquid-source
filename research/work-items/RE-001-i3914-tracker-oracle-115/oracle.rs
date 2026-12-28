// RE-001 #3914. Adapt the action-wire value into the nested L1 vote format.
use action_wire::user::{
    nested::global::{GlobalVote, ScalarKey, Setting, TtMode, UpperTt},
    ContainerMode,
};
use serde::Serialize;

#[derive(Serialize)]
struct Change {
    m: Option<&'static str>,
    n: Option<u64>,
    r: Option<&'static str>,
    k: Option<bool>,
    c: Option<bool>,
}
impl From<Setting<'static>> for Change {
    fn from(x: Setting<'static>) -> Self {
        Self {
            m: x.m.map(|m| match m {
                TtMode::E => "e",
                TtMode::A => "a",
                TtMode::D => "d",
            }),
            n: x.n,
            r: x.r,
            k: x.k,
            c: x.c,
        }
    }
}

#[derive(Serialize)]
enum Vote {
    TT {
        d: Change,
        o: Vec<(&'static str, Change)>,
        s: Vec<(&'static str, Change)>,
    },
}

#[derive(Serialize)]
enum QuorumStatus {
    Q(Vote),
    N,
}
#[derive(Serialize)]
struct ValueState {
    vks: Vec<()>,
    hvs: Vec<()>,
}
#[derive(Serialize)]
struct UniqueKeyState {
    qst: QuorumStatus,
    vts: Vec<(Vote, ValueState)>,
}

fn setting(i: usize) -> Setting<'static> {
    let flag = [Some(false), Some(true), None];
    Setting {
        m: [Some(TtMode::E), Some(TtMode::A), Some(TtMode::D), None][i % 4],
        n: (i / 4 % 2 == 0).then_some(
            [
                0,
                127,
                128,
                255,
                256,
                65535,
                65536,
                u32::MAX as u64,
                1 << 32,
                u64::MAX,
            ][i / 8 % 10],
        ),
        r: (i / 8 % 2 == 0).then_some(["", "1.20", "a\n\t\"\\\0β"][i / 16 % 3]),
        k: flag[i / 16 % 3],
        c: flag[i / 48 % 3],
    }
}

fn vote(i: usize) -> Vote {
    let d = setting(i);
    let o = ["A", "B\tβ"]
        .into_iter()
        .take(i % 3)
        .enumerate()
        .map(|(j, k)| (k, setting(i + 1 + j)))
        .collect();
    let s = [ScalarKey::UsdtUsdcPx, ScalarKey::NativePx]
        .into_iter()
        .take(i / 3 % 3)
        .enumerate()
        .map(|(j, k)| (k, setting(i + 3 + j)))
        .collect();
    let original = GlobalVote::TT(UpperTt { d, o, s });
    let GlobalVote::TT(x) = &original else {
        unreachable!()
    };
    let model = Vote::TT {
        d: x.d.into(),
        o: x.o.iter().map(|&(k, v)| (k, v.into())).collect(),
        s: x.s
            .iter()
            .map(|&(k, v)| {
                (
                    match k {
                        ScalarKey::UsdtUsdcPx => "usdtUsdcPx",
                        ScalarKey::NativePx => "nativePx",
                    },
                    v.into(),
                )
            })
            .collect(),
    };
    for (mode, bytes) in [
        (ContainerMode::Array, rmp_serde::to_vec(&model).unwrap()),
        (ContainerMode::Map, rmp_serde::to_vec_named(&model).unwrap()),
    ] {
        let wire = original.encode(mode).unwrap();
        assert_eq!(GlobalVote::decode(&wire).as_ref(), Some(&original));
        // The outer action has its own map header and first field.
        assert_eq!(bytes[0], 0x81);
        assert!(wire.ends_with(&bytes[1..]));
    }
    model
}

fn main() {
    use std::io::{self, Write};
    let mut out = io::stdout().lock();
    for i in 0..144 {
        for decided in [false, true] {
            let state = UniqueKeyState {
                qst: if decided {
                    QuorumStatus::Q(vote(i))
                } else {
                    QuorumStatus::N
                },
                vts: if decided {
                    Vec::new()
                } else {
                    vec![(
                        vote(i),
                        ValueState {
                            vks: Vec::new(),
                            hvs: Vec::new(),
                        },
                    )]
                },
            };
            for bytes in [
                serde_json::to_vec_pretty(&state).unwrap(),
                rmp_serde::to_vec(&state).unwrap(),
                rmp_serde::to_vec_named(&state).unwrap(),
            ] {
                for byte in bytes {
                    write!(out, "{byte:02x}").unwrap();
                }
                writeln!(out).unwrap();
            }
        }
    }
}
