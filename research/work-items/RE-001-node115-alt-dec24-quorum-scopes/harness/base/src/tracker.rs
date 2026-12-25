// Body of the tracked scope, included by both forms the node has: folded into a caller, and as a function.
{
    if !this.deadlock_detection {
        return run();
    }
    let caller = std::panic::Location::caller();
    let call_location = CodeLocation {
        fln: caller.file(),
        line: caller.line(),
    };
    let _guard = HELD.with(|held| {
        let (recursive, violations) = {
            let stack = held.borrow();
            if stack.iter().any(|row| row.id == this.inner) {
                (true, Vec::new())
            } else {
                (
                    false,
                    stack
                        .iter()
                        .filter_map(|row| {
                            observe(
                                row,
                                LockLocation {
                                    id: this.inner,
                                    call_location,
                                },
                            )
                        })
                        .collect(),
                )
            }
        };
        if !violations.is_empty()
            && let Some(n) = diagnostic!(95)
        {
            eprintln!(
                "[error] {} @@ [lock_ordering_violations: {:?}] n_occurrences={n}",
                LimitedDisplay(format_args!("lock ordering violations")),
                LimitedDisplay(&violations)
            );
        }
        held.borrow_mut().push(LockLocation {
            id: this.inner,
            call_location,
        });
        let pop = Pop(Some(|| {
            let popped = HELD.with(|held| held.borrow_mut().pop());
            if popped.map(|row| row.id) != Some(this.inner)
                && let Some(n) = diagnostic!(103)
            {
                eprintln!(
                    "[error] {} @@ [self: {:?}] @ [popped_lock_id: {:?}] n_occurrences={n}",
                    LimitedDisplay(format_args!("bad lock_id")),
                    LimitedDisplay(&this),
                    LimitedDisplay(&popped)
                );
            }
        }));
        if recursive {
            let stack = held.borrow().clone();
            if let Some(n) = diagnostic!(109) {
                eprintln!(
                    "[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={n}",
                    LimitedDisplay(format_args!("recursive lock")),
                    LimitedDisplay(&this),
                    LimitedDisplay(&stack)
                );
            }
        }
        drop(violations);
        pop
    });
    if !allow_rayon && is_worker() {
        let stack = HELD.with(|held| held.borrow().clone());
        let site = CodeLocation {
            fln: caller.file(),
            line: caller.line(),
        };
        if let Some(n) = occurrence(site, std::time::Instant::now()) {
            eprintln!(
                "[error] {} @@ [self: {:?}] @ [stack: {:?}] n_occurrences={n}",
                LimitedDisplay(format_args!("unexpected rayon thread index")),
                LimitedDisplay(&this),
                LimitedDisplay(&stack)
            );
        }
    }
    run()
}
