use alt_state_decode::{
    book::{Level, PerpMarket},
    User,
};
use rows::{EvmUserState, Price};

fn main() {
    black_box(read::<User, EvmUserState> as *const ());
    black_box(read::<Price, Level<PerpMarket>> as *const ());
}
