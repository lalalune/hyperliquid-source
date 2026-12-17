use node115_abci::engine::DailyEvmArchiveCompletion::{KeepFinal, NoArchive, PromoteTemporary};
use std::cell::RefCell;

struct Failure<'a>(&'a RefCell<Vec<String>>);

impl Drop for Failure<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push("drop error".into());
    }
}

#[test]
fn completion_errors_are_released_before_marking_every_selected_directory() {
    let first = String::from("cp/3/");
    let second = String::from("cp/1");
    for (decision, operation) in [
        (
            KeepFinal {
                remove_temporary: true,
            },
            Some("remove"),
        ),
        (
            KeepFinal {
                remove_temporary: false,
            },
            None,
        ),
        (PromoteTemporary, Some("promote")),
        (NoArchive, None),
    ] {
        let log = RefCell::new(Vec::new());
        let fail = |event: &str| {
            log.borrow_mut().push(event.to_owned());
            Err(Failure(&log))
        };
        decision.finish_with_markers(
            &[&first, &second, &first],
            || fail("remove"),
            || fail("promote"),
            fail,
        );
        let mut expected = Vec::new();
        if let Some(operation) = operation {
            expected.extend([operation, "drop error"]);
        }
        for path in [
            "cp/3//TAR_COMPLETE",
            "cp/1/TAR_COMPLETE",
            "cp/3//TAR_COMPLETE",
        ] {
            expected.extend([path, "drop error"]);
        }
        assert_eq!(log.into_inner(), expected, "{decision:?}");
    }
}
