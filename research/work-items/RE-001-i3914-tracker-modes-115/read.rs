// RE-001 #3914. Use the staged trading-state derives unchanged.
use alt_trading_json_decode::{
    votes::{TrailingStopSettings, TwapSettings, VoteGlobalAction},
    QuorumStatus, UniqueKeyState,
};
use serde::Deserialize;
use std::io::{self, BufRead};

// The vote map is empty in every fixture. Preserve both the action and
// payload in the comparison key without assuming any node ordering.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Vote(u8, Mode);

impl<'de> Deserialize<'de> for Vote {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let v = VoteGlobalAction::deserialize(de)?;
        let key = if matches!(v, VoteGlobalAction::Kkk(_)) {
            104
        } else {
            106
        };
        Ok(Vote(key, action(v)))
    }
}

type State = UniqueKeyState<Vote, [u8; 32], [u8; 20], ()>;

macro_rules! mode {
    ($ty:ident, $value:expr) => {
        match $value {
            $ty::E => (0, None),
            $ty::N => (1, None),
            $ty::T => (2, None),
            $ty::M(n) => (3, Some(n.0)),
        }
    };
}

type Mode = (u8, Option<u64>);

fn action(value: VoteGlobalAction) -> Mode {
    match value {
        VoteGlobalAction::Kkk(m) => mode!(TwapSettings, m),
        VoteGlobalAction::Mmm(m) => mode!(TrailingStopSettings, m),
        _ => panic!("unexpected action"),
    }
}

fn quorum(value: QuorumStatus<VoteGlobalAction>) -> Mode {
    match value {
        QuorumStatus::Q(v) => action(v),
        _ => panic!("unexpected quorum"),
    }
}

fn parse<T: serde::de::DeserializeOwned>(buf: &str, decode: impl FnOnce(T) -> Mode) {
    let mut stream = serde_json::Deserializer::from_str(buf).into_iter::<T>();
    if let Some(Ok(value)) = stream.next() {
        let (tag, number) = decode(value);
        println!("{tag} {} {}", number.unwrap_or(0), stream.byte_offset());
    } else {
        println!("error");
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (kind, buf) = line.split_once(' ').unwrap();
        match kind {
            "kkk" => parse(buf, |m| mode!(TwapSettings, m)),
            "mmm" => parse(buf, |m| mode!(TrailingStopSettings, m)),
            "action" => parse(buf, action),
            "quorum" => parse(buf, quorum),
            "state" => parse(buf, |s: State| match s.qst {
                QuorumStatus::Q(v) => v.1,
                _ => panic!("unexpected state"),
            }),
            _ => panic!("unknown case"),
        }
    }
}
