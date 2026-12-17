use bridge::deposit_votes::native::{vote_into, DepositStore};
use std::cell::RefCell;
use std::io::{self, Read, Write};

struct Fixture<'a> {
    action: &'a [u8; 96],
    finished: bool,
    reported: bool,
    reply: [u8; 96],
    trace: RefCell<String>,
}

impl Fixture<'_> {
    fn check(&self, event: &[u8; 64], amount: u64, user: &[u8; 20]) {
        assert_eq!(event, &self.action[8..72]);
        assert_eq!(amount.to_le_bytes(), self.action[..8]);
        assert_eq!(user, &self.action[72..92]);
    }
}

impl DepositStore for Fixture<'_> {
    fn finished(&self, event: &[u8; 64]) -> bool {
        assert_eq!(event, &self.action[8..72]);
        self.trace.borrow_mut().push('F');
        self.finished
    }
    fn reported(&self, event: &[u8; 64], amount: u64, user: &[u8; 20]) -> bool {
        self.check(event, amount, user);
        self.trace.borrow_mut().push('R');
        self.reported
    }
    fn vote(&mut self, event: &[u8; 64], amount: u64, user: &[u8; 20]) -> [u8; 96] {
        self.check(event, amount, user);
        self.trace.borrow_mut().push('V');
        self.reply
    }
}

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 203, 0);
    let mut stdout = io::stdout().lock();
    for row in data.chunks_exact(203) {
        let action = row[..96].try_into().unwrap();
        let mut fixture = Fixture {
            action,
            finished: row[104] != 0,
            reported: row[105] != 0,
            reply: row[107..].try_into().unwrap(),
            trace: RefCell::default(),
        };
        let mut out = [row[106]; 104];
        vote_into(
            &mut fixture,
            u64::from_le_bytes(row[96..104].try_into().unwrap()),
            action,
            &mut out,
        );
        write!(stdout, "{:3}", fixture.trace.into_inner()).unwrap();
        stdout.write_all(&out).unwrap();
    }
}
