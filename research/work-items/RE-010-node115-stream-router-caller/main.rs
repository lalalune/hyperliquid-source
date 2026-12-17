//! RE-010 #3924. Probe for the stream router caller at 0x27048a0, the
//! IntoIter fold behind Exchange::stream. The wrapped caller 0x2c69220 is
//! kept from its packet because it shares the usage map, router and types.
//! Object comparison only: unresolved declarations mark service boundaries.
include!("user.rs");
include!("types.rs");

/// Argument block of 0x3becda0. This declaration order makes rustc choose
/// the observed offsets, which are asserted below. Names are inferred.
pub struct Request<'a> {
    settings: Settings,
    user: User,
    effective: User,
    action: &'a Action,
    exchange: &'a Exchange,
    flag: bool,
    deadline: Option<u64>,
    context: Option<[u8; 32]>,
}

unsafe extern "Rust" {
    safe fn release(value: &mut Owned);
    safe fn weight(action: &Action) -> u64;
    safe fn preflight(checks: &[u8; 16], request: &Request) -> Early;
    safe fn central(ex: &mut Exchange, user: &User, action: &Action) -> Reply;
    safe fn release_action(action: &mut Action);
    safe fn convert_ok(success: &Success, kind: bool) -> Converted;
    safe fn error_text(error: &ActionError, kind: bool) -> Failure;
}

/// One 0x148-byte input row. Offsets are read from the target and asserted
/// below. The bool flag of the deadline is tested with test r8b,1 in the
/// target, so it is not the tag of an Option<u64>. A bool kind gives the
/// observed kind and context offsets; a u8 kind does not. Names are ours.
pub struct Pending {
    deadline: (bool, u64),
    action: Action,
    meta: (u64, u64),
    user: User,
    kind: bool,
    context: Option<[u8; 32]>,
}

/// Converted reply, 0x28 bytes. Tags 0..14 come from 0x36aec00, 15 carries
/// the 24-byte error description from 0x25f77a0.
#[repr(u8)]
pub enum Converted {
    A0([u64; 4]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7,
    A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13, A14 = 14,
    Failed(Failure) = 15,
}
pub struct Failure([u64; 3]);

pub struct Receipt {
    action: Action,
    result: Converted,
    user: User,
}
pub struct Processed {
    receipt: Receipt,
    meta: (u64, u64),
    context: Option<[u8; 32]>,
}

#[inline(never)]
fn convert_err(error: &ActionError, kind: bool) -> Failure {
    error_text(error, kind)
}

impl Clock {
    /// Block time in milliseconds since the epoch, as chrono computes it.
    #[inline(always)]
    fn millis(&self) -> i64 {
        let ymdf = self.date;
        let mut year = (ymdf >> 13).wrapping_sub(1);
        let mut ndays: i32 = 0;
        if year < 0 {
            let excess = 1 + year.wrapping_neg() / 400;
            year = year.wrapping_add(excess.wrapping_mul(400));
            ndays = ndays.wrapping_sub(excess.wrapping_mul(146_097));
        }
        let div_100 = year / 100;
        ndays = ndays.wrapping_add((year.wrapping_mul(1461) >> 2).wrapping_sub(div_100).wrapping_add(div_100 >> 2));
        let days = ndays.wrapping_add((ymdf >> 4) & 0x1ff);
        let secs = i64::from(days.wrapping_sub(719_163)).wrapping_mul(86_400).wrapping_add(i64::from(self.seconds));
        secs.wrapping_mul(1000).wrapping_add(i64::from(self.nanos / 1_000_000))
    }
}

impl Exchange {
    #[inline(always)]
    fn process(&mut self, row: Pending) -> Processed {
        let Pending { deadline, action, meta, user, kind, context } = row;
        let key = UsageKey(user.0);
        let reply = if deadline.0 && deadline.1 < self.clock.millis().max(0) as u64 {
            self.charge(key, &action);
            Err(ActionError::Expired)
        } else {
            self.dispatch(user, &action, context.is_some())
        };
        let result = match reply {
            Ok(ref success) => convert_ok(success, kind),
            Err(error) => Converted::Failed(convert_err(&error, kind)),
        };
        self.sequence = Some(match self.sequence {
            Some(n) => n.saturating_add(1),
            None => 1,
        });
        Processed { receipt: Receipt { action, result, user }, meta, context }
    }

    #[inline(never)]
    pub fn stream(&mut self, rows: Vec<Pending>, out: &mut Vec<Processed>) {
        out.extend(rows.into_iter().map(|row| self.process(row)));
    }
}

mod admission {
    use super::*;

    /// Indexed lookup only. The handlers' override chain is not consulted.
    pub fn owner(ex: &Exchange, user: User) -> Option<User> {
        ex.alias_table.get(&user).copied()
    }

    pub fn check(checks: &[u8; 16], request: Request) -> Early {
        preflight(checks, &request)
    }
}

impl Exchange {
    #[inline(never)]
    pub fn wrapped(
        &mut self,
        user: &User,
        action: &Action,
        flag: bool,
        deadline: Option<u64>,
        context: Option<[u8; 32]>,
    ) -> Reply {
        let request = Request {
            effective: admission::owner(self, *user).unwrap_or(*user),
            settings: self.settings,
            user: *user,
            action,
            exchange: self,
            flag,
            deadline,
            context,
        };
        let early = admission::check(&self.checks, request);
        if let Err(ActionError::Expired) = early {
            self.charge(UsageKey(user.0), action);
        }
        let early = early?;
        if let Some(reply) = early {
            return Ok(reply);
        }
        self.dispatch(*user, action, context.is_some())
    }
}

fn main() {
    let mut ex = black_box(Box::new(Exchange::empty()));
    let user = User([1; 20]);
    other::touch_other(&mut ex.alias_table, user);
    other_usage(&mut ex.usage, UsageKey(user.0));
    black_box(&ex.usage);
    let action = black_box(Action { tag: false, body: [0; 0xef] });
    black_box(Exchange::stream as *const ());
    let mut out = Vec::new();
    ex.stream(black_box(Vec::new()), &mut out);
    black_box(out);
    black_box(Exchange::wrapped as *const ());
    let _ = black_box(ex.wrapped(&user, &action, black_box(true), black_box(Some(2)), black_box(None)));
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(offset_of!(Exchange, clock) == 0x60);
    assert!(offset_of!(Exchange, usage) == 0x968);
    assert!(offset_of!(Exchange, settings) == 0x3858);
    assert!(offset_of!(Exchange, alias_table) == 0x3ca0);
    assert!(offset_of!(Exchange, checks) == 0x40c0);
    assert!(offset_of!(Request, deadline) == 0);
    assert!(offset_of!(Request, settings) == 0x10);
    assert!(offset_of!(Request, action) == 0x50);
    assert!(offset_of!(Request, exchange) == 0x58);
    assert!(offset_of!(Request, user) == 0x60);
    assert!(offset_of!(Request, effective) == 0x74);
    assert!(offset_of!(Request, flag) == 0x88);
    assert!(offset_of!(Request, context) == 0x89);
    assert!(size_of::<Usage>() == 64);
    assert!(size_of::<Pending>() == 0x148 && size_of::<Processed>() == 0x168);
    assert!(offset_of!(Pending, action) == 0x10 && offset_of!(Pending, meta) == 0x100);
    assert!(offset_of!(Pending, user) == 0x110 && offset_of!(Pending, kind) == 0x124);
    assert!(offset_of!(Pending, context) == 0x125 && size_of::<Converted>() == 0x28);
    assert!(offset_of!(Processed, meta) == 0x130 && offset_of!(Processed, context) == 0x140);
    assert!(offset_of!(Receipt, result) == 0xf0 && offset_of!(Receipt, user) == 0x118);
    assert!(size_of::<Reply>() == 128 && size_of::<Early>() == 128);
};
