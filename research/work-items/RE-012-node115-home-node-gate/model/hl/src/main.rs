use std::hint::black_box;
use node::node::{check_home_node, HomeUser, State};
use ::node::{first_validator, validator_0, validator_1, validator_2, validator_3, validator_4, validator_5, validator_6, validator_7};

fn main() {
    let state: &State = black_box(unsafe { &*(8 as *const State) });
    let ip = black_box(std::net::Ipv4Addr::new(1, 2, 3, 4));
    let home: &HomeUser = black_box(unsafe { &*(16 as *const HomeUser) });
    check_home_node(&ip, home, state);
    check_home_node(black_box(&ip), black_box(home), black_box(state));
    black_box(first_validator(state));
    let a = black_box(l1::Address([1; 20]));
    black_box(::node::node::resolves_any(state, &a, &a));
    black_box(::node::root_filler(black_box(1)));
    black_box(::node::node::node_filler(black_box(1)));
    black_box(validator_0(state));
    black_box(validator_1(state));
    black_box(validator_2(state));
    black_box(validator_3(state));
    black_box(validator_4(state));
    black_box(validator_5(state));
    black_box(validator_6(state));
    black_box(validator_7(state));
}
