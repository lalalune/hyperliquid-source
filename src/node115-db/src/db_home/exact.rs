use super::CheckpointCandidate;

// 0x4468c20 checks the shared Once before scanning and again while
// the scan error is live. An ordinary miss skips that second check.
#[inline(never)]
pub(super) fn select<E>(
    scan: impl FnOnce() -> Result<Vec<CheckpointCandidate>, E>,
    height: u64,
    initialize: impl Fn(),
) -> Option<CheckpointCandidate> {
    initialize();
    match scan() {
        Ok(rows) => rows.into_iter().find(|row| row.height == height),
        Err(_error) => {
            initialize();
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Failure<'a>(&'a RefCell<Vec<&'static str>>);

    impl Drop for Failure<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push("drop");
        }
    }

    #[test]
    fn only_scan_failure_rechecks_before_drop() {
        let events = RefCell::new(Vec::new());
        let initialize = || events.borrow_mut().push("init");
        let failed = || {
            events.borrow_mut().push("scan");
            Err(Failure(&events))
        };
        assert_eq!(select(failed, 7, initialize), None);
        assert_eq!(events.take(), ["init", "scan", "init", "drop"]);

        let rows = || {
            events.borrow_mut().push("scan");
            Ok::<_, Failure<'_>>(
                ["first", "second"]
                    .map(|name| CheckpointCandidate {
                        path: name.into(),
                        height: 7,
                    })
                    .into(),
            )
        };
        assert_eq!(select(rows, 8, initialize), None);
        assert_eq!(events.take(), ["init", "scan"]);
        assert_eq!(
            select(rows, 7, initialize).unwrap().path.to_str(),
            Some("first")
        );
        assert_eq!(events.take(), ["init", "scan"]);
    }
}
