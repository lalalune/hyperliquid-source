use node115_base::runtime_utils::run_maybe_blocking;
use std::cell::Cell;
use std::rc::Rc;

#[test]
fn direct_mode_skips_the_adapter_and_moves_the_result() {
    let token = Rc::new(5);
    let address = Rc::as_ptr(&token);
    let result = run_maybe_blocking(move || token, 0, |_| panic!("entered runtime"));
    assert_eq!(Rc::as_ptr(&result), address);
}

#[test]
fn every_nonzero_mode_uses_the_adapter_once() {
    for mode in [1, 2, 256, 1 << 31, u32::MAX] {
        let state = Cell::new(0);
        let result = run_maybe_blocking(
            || {
                assert_eq!(state.replace(2), 1);
                Err::<(), _>("work failed")
            },
            mode,
            |work| {
                assert_eq!(state.replace(1), 0);
                let result = work();
                assert_eq!(state.replace(3), 2);
                result
            },
        );
        assert_eq!(result, Err("work failed"));
        assert_eq!(state.get(), 3);
    }
}
