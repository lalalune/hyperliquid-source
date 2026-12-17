//! RE-010 #3924. The wrapped action caller at 0x2c69220. Object comparison
//! only: unresolved declarations mark the service boundaries.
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
        self.dispatch(user, action, context.is_some())
    }
}

fn main() {
    let mut ex = black_box(Box::new(Exchange::empty()));
    let user = User([1; 20]);
    other::touch_other(&mut ex.alias_table, user);
    other_usage(&mut ex.usage, UsageKey(user.0));
    black_box(&ex.usage);
    let action = black_box(Action([0; 0xf0]));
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
    assert!(size_of::<Reply>() == 128 && size_of::<Early>() == 128);
};
