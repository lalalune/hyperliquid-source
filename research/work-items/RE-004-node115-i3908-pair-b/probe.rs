// MIT. Keep the existing harness reachable in a static archive. No executable link.
include!("../RE-004-i3908-a-perp-amounts/harness/bin/src/main.rs");

#[no_mangle]
pub fn collect_probe() {
    main()
}
