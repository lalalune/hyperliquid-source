use state::{Account, Address, State};
use std::hint::black_box;

fn main() {
    black_box([sorts::closing_last as fn(&mut [sorts::Order], &State, &Address), sorts::closing_last_again]);
    black_box([sorts::mixed_a as fn(&mut [sorts::Order]), sorts::mixed_b, sorts::mixed_c]);
    black_box(State::size as fn(&State, Address, u64) -> i64);
    black_box(State::word as fn(&State, Address, u64) -> Option<u64>);
    black_box(State::holds as fn(&State, Address, u64) -> bool);
    black_box(State::clear as fn(&mut State, Address));
    black_box(State::entry as fn(&mut State, Address, fn() -> Account) -> &mut Account);
    black_box([State::remove as fn(&mut State, Address) -> Option<Account>, State::shift]);
    black_box(state::lookup as fn(&_, &_) -> Option<u64>);
    black_box([shared::sorted as fn(&[sorts::Order], &State, &Address) -> Vec<sorts::Order>, uses::marked]);
    black_box(State::has as fn(&State, Address) -> bool);
    black_box(State::put as fn(&mut State, Address, Account) -> Option<Account>);
}
