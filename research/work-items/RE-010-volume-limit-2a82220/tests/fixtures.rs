use super::*;
use std::cell::RefCell;

pub const KEY: Address = *b"0123456789abcdefghij";
pub const SPECIAL: Address = [7; 20];
pub const STEP: u64 = 500_000_000;

#[derive(Debug, PartialEq)]
pub enum Event {
    Lookup(Address),
    Predicate(Address),
    GroupProbe(Address),
    GlobalProbe(Address),
    Overflow(Site),
}

thread_local! {
    static EVENTS: RefCell<Vec<Event>> = const { RefCell::new(Vec::new()) };
}

pub fn observe(event: Event) {
    EVENTS.with(|log| log.borrow_mut().push(event));
}

pub unsafe fn special(key: &Address) -> bool {
    observe(Event::Predicate(*key));
    *key == SPECIAL
}

pub unsafe fn report(code: u8, site: &Site) {
    assert_eq!(code, 0);
    observe(Event::Overflow(*site));
}

#[track_caller]
pub fn check(ex: &Exchange, action: Action, expected: Response, calls: &[Event]) {
    let result = target::target_fn(ex, &action);
    let actual = EVENTS.with(|log| log.take());
    assert_eq!(result, expected);
    assert_eq!(actual, calls);
}

pub fn detail(mode: u8, blocked: bool) -> Detail {
    Detail {
        pad: [0; 0x19],
        mode,
        gap: [0; 0x17],
        blocked,
    }
}

pub fn account(addr: Address, blocked: bool, exempt: bool) -> Account {
    Account {
        pad: [0; 0xa0],
        blocked,
        gap: [0; 0x17],
        exempt,
        more: [0; 15],
        addr,
    }
}

pub fn exchange(key: Address, value: u64) -> Exchange {
    Exchange {
        pad: [0; 126],
        rows: vec![],
        gap: [0; 0x3b8],
        groups: vec![],
        more: [0; 0x190],
        records: vec![RecordRow {
            hash: 0,
            record: Record {
                value,
                ..Record::default()
            },
            key,
        }],
    }
}

impl Exchange {
    pub fn group(&mut self, key: Address, scaled: u64, raw: u64) {
        let value = Local {
            volume: Volume { scaled, raw },
            ..Local::default()
        };
        self.groups.push(Group {
            pad: [0; 12],
            rows: vec![Row {
                value,
                hash: 0,
                key,
            }],
            tail: [0; 0x498],
        });
    }

    pub fn global(&mut self, key: Address, scaled: u64, raw: u64) {
        let value = Global {
            volume: Volume { scaled, raw },
            ..Global::default()
        };
        self.rows.push(Row {
            value,
            hash: 0,
            key,
        });
    }
}
