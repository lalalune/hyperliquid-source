// The conversion is local to these wrappers. A returned action envelope
// (SpotUser) bypasses the unit-result conversion.
type Check = Result<(), ActionError>;
#[inline(always)]
fn reply(result: Check) -> ActionResultWrap {
    match result {
        Ok(()) => ActionResultWrap::OkUnit,
        Err(error) => ActionResultWrap::Err(error),
    }
}

static REASSESS: [u32; 3] = [0xf6401a, 0, 0];

// Opaque calls. Each signature describes only the values passed here.
#[inline(never)]
fn claim(ex: &mut Exchange, user: &User) -> Check {
    black_box((ex, user));
    black_box(Ok(()))
}
#[inline(never)]
fn validator(ex: &mut Exchange, user: &User, action: &Act) -> Check {
    black_box((ex, user, action));
    black_box(Ok(()))
}
#[inline(never)]
fn spot(mode: u32, user: &User, ex: &mut Exchange) -> ActionResultWrap {
    black_box((mode, user, ex));
    black_box(ActionResultWrap::OkUnit)
}
#[inline(never)]
fn fees(ex: &mut Exchange, words: &[u32; 3]) {
    black_box((ex, words));
}
#[inline(never)]
fn abstraction(ex: &mut Exchange, mut owner: User, caller: &User, mode: u32, flag: bool) -> Check {
    black_box((ex, &mut owner, caller, mode, flag));
    black_box(Ok(()))
}

macro_rules! handler {
    ($name:ident($ex:ident, $user:ident $(, $arg:ident: $ty:ty)?) $body:block) => {
        #[inline(never)]
        pub fn $name($ex: &mut Exchange, $user: &User $(, $arg: $ty)?) -> ActionResultWrap {
            let mut effective;
            if let Some(override_key) = alias_override($ex, $user) {
                effective = override_key;
            } else {
                effective = *$user;
                let lookup = *$user;
                if let Some(&alias) = $ex.alias_table.get(&lookup) {
                    effective = alias;
                }
            }
            if $ex.prior_keys.contains($user) || $ex.prior_keys.contains(&effective) {
                return ActionResultWrap::Err(ActionError::PriorKey);
            }
            let keys = AuxSet::new();
            if let Err(e) = check1($ex, &effective, &keys) {
                return ActionResultWrap::Err(e);
            }
            if let Err(e) = check2($ex, effective, keys, 0) {
                return ActionResultWrap::Err(e);
            }
            $body
        }
    }
}

handler!(claim_rewards(ex, user) { reply(claim(ex, user)) });
handler!(cvalidator(ex, user, action: &Act) { reply(validator(ex, user, action)) });
handler!(spot_user(ex, user, mode: u32) { spot(mode & 255, user, ex) });
handler!(reassess_fees(ex, user) {
    reply(if ex.mode == 3 {
        Err(ActionError::Mode)
    } else {
        fees(ex, &REASSESS);
        Ok(())
    })
});
handler!(agent_enable(ex, user) { reply(abstraction(ex, *user, user, 2, false)) });
handler!(agent_set(ex, user, mode: u32) { reply(abstraction(ex, *user, user, mode & 255, false)) });

// The standalone inner handlers take a payload address in the first
// explicit argument position. The enable variant never reads it.
#[inline(never)]
pub fn inner_enable(_action: &Act, user: User, ex: &mut Exchange) -> ActionResultWrap {
    reply(abstraction(ex, user, &user, 2, false))
}

#[inline(never)]
pub fn inner_set(mode: &u32, user: User, ex: &mut Exchange) -> ActionResultWrap {
    let mode = *mode & 255;
    reply(abstraction(ex, user, &user, mode, false))
}

fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 10],
        mode: 0,
        _pad2: [0; 0x3ca0 - 0xb9b],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);
    let act = Act([7; 4]);
    use_into_iter_other(AuxSet::new());
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxSet::new(), black_box(1)));
    let _ = black_box(abstraction(&mut ex, u, &u, 0, black_box(true)));
    fees(&mut ex, black_box(&REASSESS));
    black_box(claim_rewards(&mut ex, &u));
    black_box(cvalidator(&mut ex, &u, &act));
    black_box(spot_user(&mut ex, &u, black_box(5)));
    black_box(reassess_fees(&mut ex, &u));
    black_box(agent_enable(&mut ex, &u));
    black_box(agent_set(&mut ex, &u, black_box(7)));
    // Preserve the externally visible Rust calling convention.
    black_box(cvalidator as *const ());
    black_box(inner_enable as *const ());
    black_box(inner_set as *const ());
}
