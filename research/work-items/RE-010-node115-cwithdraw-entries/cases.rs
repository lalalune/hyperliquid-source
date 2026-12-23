// Replay is linked only to this fixture. Compare the observable sequence at
// the category-count, arithmetic, queue and recording boundaries.
use std::cell::RefCell;
use std::io::{self, BufRead};

#[derive(Default)]
struct Trace {
    counts: [u64; 4],
    prices: [u64; 4],
    reply: u64,
    events: String,
}
thread_local! { static TRACE: RefCell<Trace> = RefCell::default(); }
const USER: User = [0x73; 20];
const CLOCK: [u32; 3] = [0xf6401a, 45678, 7654321];

unsafe fn product(
    _: &State,
    user: &User,
    i: usize,
    category: u8,
    flag: bool,
) -> Result<u64, Error> {
    assert_eq!((*user, category, flag), (USER, 4, false));
    TRACE.with_borrow_mut(|t| {
        t.events.push_str(&i.to_string());
        t.counts[i].checked_mul(t.prices[i]).ok_or(Error::Product)
    })
}
unsafe fn report(kind: u32, _: &'static std::panic::Location<'static>) {
    assert_eq!(kind, 0);
    TRACE.with_borrow_mut(|t| t.events.push('!'));
}
unsafe fn queue(
    staking: &mut [u64; 50],
    chain: u8,
    user: User,
    amount: u64,
    required: u64,
    now: [u32; 3],
) -> Done {
    assert_eq!((staking[0], user, now), (99, USER, CLOCK));
    TRACE.with_borrow_mut(|t| {
        t.events.push_str(&format!("q{chain},{amount},{required}"));
        match t.reply {
            0x1a2 => Ok(()),
            0x141 => Err(Error::Locked),
            0x142 => Err(Error::Balance),
            0x143 => Err(Error::Full),
            _ => unreachable!(),
        }
    })
}
#[cfg(recording)]
unsafe fn record(log: &mut [u8; 0xb70], e: Event<'_>) {
    assert_eq!(
        (log[0], e.context[0], e.user, e.state.time, e.flag),
        (77, 88, USER, CLOCK, false)
    );
    TRACE.with_borrow_mut(|t| {
        t.events
            .push_str(&format!("e{},{},{}", e.chain, e.amount, e.token))
    });
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [has, token, chain, amount, reply] = <[u64; 5]>::try_from(&v[..5]).unwrap();
        let mut s = State {
            head: Header {
                time: CLOCK,
                prefix: [0; 12],
            },
            space: [0; 16],
            native: (has == 1).then_some(token),
            context: [88; 230],
            #[cfg(recording)]
            log: [77; 0xb70],
            tail: [0; 0x3da],
            chain: chain as u8,
            spare: [0; 0x1ed],
            staking: [99; 50],
        };
        TRACE.replace(Trace {
            counts: v[5..9].try_into().unwrap(),
            prices: v[9..].try_into().unwrap(),
            reply,
            events: String::new(),
        });
        let status = match withdraw(&mut s, &USER, amount) {
            Ok(()) => 0x1a2,
            Err(Error::Amount) => 0x31,
            Err(Error::NoToken) => 0x10a,
            Err(Error::Product) => 0xc5,
            Err(Error::Locked) => 0x141,
            Err(Error::Balance) => 0x142,
            Err(Error::Full) => 0x143,
            _ => unreachable!(),
        };
        TRACE.with_borrow(|t| println!("{status:x}:{}", t.events));
    }
}
