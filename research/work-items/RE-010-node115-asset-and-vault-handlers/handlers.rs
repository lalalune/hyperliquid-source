// The argument to 0x2785b80 consists of the exchange and one owned asset.
// The selector itself is an opaque, fallible call in this comparison.
#[allow(dead_code)]
struct Scalar<'a> {
    iter: std::array::IntoIter<u32, 1>,
    ctx: &'a Exchange,
}

#[inline(never)]
fn choose(mut request: Scalar) -> Selection {
    black_box(&mut request);
    black_box(Ok(AuxMap::new()))
}

#[inline(never)]
fn vault(ex: &mut Exchange, user: &User, mut action: [u8; 22]) -> Result<(), ActionError> {
    black_box((ex, user, &mut action));
    black_box(Ok(()))
}

macro_rules! wrapper {
    ($name:ident($ex:ident, $user:ident, $act:ident: $ty:ty) $selection:expr, $sink:expr) => {
        #[inline(never)]
        pub fn $name($ex: &mut Exchange, $user: &User, $act: &$ty) -> ActionResultWrap {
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
            let keys = match action_keys($selection) {
                Ok(keys) => keys,
                Err(e) => return ActionResultWrap::Err(e),
            };
            if let Err(e) = check1($ex, &effective, &keys) {
                return ActionResultWrap::Err(e);
            }
            if let Err(e) = check2($ex, effective, keys, 0) {
                return ActionResultWrap::Err(e);
            }
            $sink
        }
    };
}

macro_rules! asset {
    ($name:ident, $offset:literal, $sink:ident, $($copy:tt)?) => {
        wrapper!($name(ex, user, act: Act)
            choose(Scalar { iter: [act.0[$offset / 4]].into_iter(), ctx: ex }),
            $sink(act, $($copy)? user, ex)
        );
    }
}

asset!(isolated_margin, 8, sink_ref,);
asset!(top_up, 24, sink_val, *);
asset!(leverage, 4, sink_ref,);
asset!(trailing_stop, 80, sink_val, *);

wrapper!(vault_modify(ex, user, act: [u8; 22])
    select(|| Key::Dex(0)),
    match vault(ex, user, *act) {
        Ok(()) => ActionResultWrap::Unit,
        Err(e) => ActionResultWrap::Err(e),
    }
);

wrapper!(outcome_deploy(ex, user, act: Act)
    select(|| Key::Outcome),
    sink_val(act, *user, ex)
);

fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);
    let act = Act([7; 22]);
    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    black_box(isolated_margin(&mut ex, &u, &act));
    black_box(top_up(&mut ex, &u, &act));
    black_box(leverage(&mut ex, &u, &act));
    black_box(trailing_stop(&mut ex, &u, &act));
    black_box(vault_modify(&mut ex, &u, &black_box([1; 22])));
    black_box(outcome_deploy as *const ());
    black_box(outcome_deploy(&mut ex, &u, &act));
}
