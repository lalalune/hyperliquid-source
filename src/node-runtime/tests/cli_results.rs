use node_runtime::cli::{Command, expect_generated_wallet, parse_args};
use std::{cell::Cell, panic::catch_unwind, rc::Rc};

fn command(json: &str) -> Command {
    parse_args(&["--chain", "Local", "send-signed-action", "--action", json])
        .unwrap()
        .command
}

#[derive(Debug, PartialEq, serde::Deserialize)]
struct Fixture<'a> {
    label: &'a str,
    count: u64,
}

#[test]
fn action_borrows_from_the_command_and_rejects_invalid_and_trailing_input() {
    let cmd = command(r#"{"label":"local","count":18446744073709551615} "#);
    assert_eq!(
        cmd.parse_action(),
        Some(Fixture {
            label: "local",
            count: u64::MAX
        })
    );
    assert_eq!(
        Command::ApproveNonExpiringAgent.parse_action::<Fixture>(),
        None
    );
    for (input, diagnostic) in [
        ("", "EOF while parsing a value"),
        (r#"{"label":"a"}"#, "missing field `count`"),
        (r#"{"label":"a","count":-1}"#, "invalid value"),
        (r#"{"label":"a","count":0} {}"#, "trailing characters"),
    ] {
        let cmd = command(input);
        let msg = catch_unwind(|| cmd.parse_action::<Fixture>()).unwrap_err();
        let msg = msg.downcast_ref::<String>().unwrap();
        assert!(msg.starts_with("could not parse action: Error("), "{msg}");
        assert!(msg.contains(diagnostic), "{msg}");
    }
}

#[test]
fn action_tail_matches_the_four_whitespace_bytes_at_1d77f7c() {
    for byte in 0..=127u8 {
        let cmd = command(&format!("[]{}", char::from(byte)));
        let parsed = catch_unwind(|| cmd.parse_action::<[u8; 0]>());
        if matches!(byte, 9 | 10 | 13 | 32) {
            assert_eq!(parsed.unwrap(), Some([]));
        } else {
            let msg = parsed.unwrap_err();
            assert!(
                msg.downcast_ref::<String>()
                    .unwrap()
                    .starts_with("could not parse action: Error(\"trailing characters\"")
            );
        }
    }
}

#[test]
fn opaque_wallet_result_moves_success_and_drops_the_error_once() {
    let fixture = Box::new(std::array::from_fn::<_, 19, _>(|i| i as u64));
    let addr = fixture.as_ptr();
    let returned = expect_generated_wallet::<_, ()>(Ok(fixture));
    assert_eq!(returned.as_ptr(), addr);
    assert_eq!(returned[18], 18);

    #[derive(Debug)]
    struct Rejected(Rc<Cell<usize>>);
    impl Drop for Rejected {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let drops = Rc::new(Cell::new(0));
    let error = Rejected(drops.clone());
    let msg = catch_unwind(std::panic::AssertUnwindSafe(|| {
        expect_generated_wallet::<[u64; 19], _>(Err(error))
    }))
    .unwrap_err();
    assert!(
        msg.downcast_ref::<String>()
            .unwrap()
            .starts_with("invalid generated wallet key: Rejected(")
    );
    assert_eq!(drops.get(), 1);
}
