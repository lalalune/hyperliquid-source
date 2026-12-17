// Admission keys projected from the code that precedes 0x243d590.
// Keep all variants so Dex and Outcome have the observed layouts.
#[allow(dead_code)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Market {
    Perp(usize),
    Spot(usize),
}

#[allow(dead_code)]
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Key {
    Dex(usize),
    Market(Market),
    Token(usize),
    Outcome,
    Explicit(bool),
}

#[inline(never)]
fn insert_key(keys: &mut AuxMap, key: Key) {
    keys.insert(key);
}

type Selection = Result<AuxMap, ActionError>;

#[inline]
fn select(make_key: impl FnOnce() -> Key) -> Selection {
    let mut keys = AuxMap::new();
    insert_key(&mut keys, make_key());
    Ok(keys)
}

// Preserve the fallible selection boundary. Folding the two result
// conversions into a single match changed the stack frame by 32 bytes.
#[inline(always)]
fn action_keys<E>(selection: Result<AuxMap, E>) -> Selection
where
    ActionError: From<E>,
{
    Ok(selection?)
}

macro_rules! handler {
    ($name:ident, $key:expr, $sink:ident, $($borrow:tt)?) => {
        #[inline(never)]
        pub fn $name(ex: &mut Exchange, user: &User, act: &Act) -> ActionResultWrap {
            let mut effective;
            if let Some(override_key) = alias_override(ex, user) {
                effective = override_key;
            } else {
                effective = *user;
                let lookup = *user;
                if let Some(&alias) = ex.alias_table.get(&lookup) {
                    effective = alias;
                }
            }
            if ex.prior_keys.contains(user) || ex.prior_keys.contains(&effective) {
                return ActionResultWrap::Err(ActionError::PriorKey);
            }
            let keys = match action_keys(select(|| $key)) {
                Ok(keys) => keys,
                Err(e) => return ActionResultWrap::Err(e),
            };
            if let Err(e) = check1(ex, &effective, &keys) {
                return ActionResultWrap::Err(e);
            }
            if let Err(e) = check2(ex, effective, keys, 0) {
                return ActionResultWrap::Err(e);
            }
            $sink(act, $($borrow)? user, ex)
        }
    }
}

handler!(dex_value, Key::Dex(0), sink_val, *);
handler!(dex_ref, Key::Dex(0), sink_ref,);
handler!(outcome, Key::Outcome, sink_val, *);

fn main() {
    let mut ex = Exchange {
        _pad0: [0; 0xb78],
        prior_keys: BTreeSet::new(),
        _pad1: [0; 0x3ca0 - 0xb78 - 24],
        alias_table: IndexMap::with_hasher(SipState::default()),
    };
    let u = User([1; 20]);
    let act = Act([7; 4]);
    let mut keys = AuxMap::new();
    keys.insert(Key::Token(0));
    use_into_iter_other(keys);
    other::touch_other(&mut ex.alias_table, u);
    let _ = black_box(check2(&ex, u, AuxMap::new(), black_box(1)));
    black_box(dex_value(&mut ex, &u, &act));
    black_box(dex_ref(&mut ex, &u, &act));
    black_box(outcome(&mut ex, &u, &act));
}
