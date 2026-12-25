#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited;
#[no_mangle]
pub fn display(args: &core::fmt::Arguments, f: &mut core::fmt::Formatter) -> core::fmt::Result {
    core::fmt::Display::fmt(&limited::LimitedDisplay(*args), f)
}

#[cfg(test)]
#[path = "../../../src/node115-evm-rpc-expensive-call-limiter/base-log-stub/src/lib.rs"]
mod stub;

#[test]
fn split_code_point() {
    let prefix = "a".repeat(9999);
    let input = format!("{prefix}é");
    assert_eq!(
        limited::LimitedDisplay(&input).to_string(),
        format!("{prefix}[...]")
    );
    assert_eq!(stub::Truncated(&input).to_string(), "[...]");
    for len in [9999, 10000, 10001] {
        let text = "x".repeat(len);
        let expected = if len < 10000 {
            text.clone()
        } else {
            format!("{}[...]", &text[..10000])
        };
        assert_eq!(limited::LimitedDisplay(&text).to_string(), expected);
        assert_eq!(stub::Truncated(&text).to_string(), expected);
    }
}
