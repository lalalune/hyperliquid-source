use node115_fee_trial::{start, Date, Outcome, State};
extern "C" {
    fn fetestexcept(mask: i32) -> i32;
}
fn main() {
    let lane: usize = std::env::args().nth(1).unwrap().parse().unwrap();
    let mut fees = ["0"; 4];
    let mut req = [0.; 4];
    let mut base = [0.; 4];
    fees[lane] = "1";
    req[lane] = 1.;
    base[lane] = f64::MAX;
    let mode = std::env::args().nth(2).unwrap();
    if mode == "early" {
        base[(lane + 3) % 4] = 1.;
    }
    if mode == "control" {
        base[lane] = 0.;
    }
    let mut state = State {
        disabled: 0,
        default_rates: base,
        templates: vec![req],
        alternatives: vec![],
        discounts: vec![[0., f64::MAX]],
        users: Default::default(),
    };
    let now = Date::from_ce_days(719163).unwrap();
    // Linux x86-64 glibc FE_OVERFLOW. Read only, one process per case.
    assert_eq!(unsafe { fetestexcept(8) }, 0);
    let outcome = start(&mut state, [1; 20], now, fees, &[]);
    let flag = unsafe { fetestexcept(8) };
    assert_eq!(outcome, Outcome::Status(0x1a2));
    assert_eq!(
        state.users[&[1; 20]].custom.as_ref().unwrap().active[lane],
        -f64::MAX
    );
    println!("{mode} lane {lane} status 1a2 active -MAX overflow {flag}");
}
