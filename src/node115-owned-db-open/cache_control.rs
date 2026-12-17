//! Sequential observations of the native shared cache control block reached
//! from #115 rocksdb_cache_destroy. The Rust Arc has already released its
//! payload at this boundary. No concurrent memory access is modeled here.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheCounts {
    pub strong: u32,
    /// Includes the implicit weak reference while the payload is alive.
    pub weak: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decrement {
    Plain,
    Locked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseStep {
    ClearBoth,
    Strong(Decrement),
    Dispose,
    Weak(Decrement),
    Destroy,
}

impl CacheCounts {
    /// Release one valid native owner. The libc flag is sampled separately
    /// before each decrement. The disposal hook may release other weak owners.
    /// Destroy records the last observable state before freeing the control.
    pub fn release(
        &mut self,
        mut single_threaded: impl FnMut() -> bool,
        dispose: impl FnOnce(&mut u32),
        mut observe: impl FnMut(ReleaseStep, Self),
    ) {
        use ReleaseStep::*;
        let mut mode = || {
            if single_threaded() {
                Decrement::Plain
            } else {
                Decrement::Locked
            }
        };
        let unique = self.strong == 1 && self.weak == 1;
        if unique {
            self.strong = 0;
            self.weak = 0;
            observe(ClearBoth, *self);
        } else {
            let op = mode();
            self.strong = self.strong.wrapping_sub(1);
            observe(Strong(op), *self);
            if self.strong != 0 {
                return;
            }
        }
        observe(Dispose, *self);
        dispose(&mut self.weak);
        if !unique {
            let op = mode();
            self.weak = self.weak.wrapping_sub(1);
            observe(Weak(op), *self);
            if self.weak != 0 {
                return;
            }
        }
        observe(Destroy, *self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_skips_thread_flag_and_clears_before_disposal() {
        let mut counts = CacheCounts { strong: 1, weak: 1 };
        let mut steps = [
            ReleaseStep::ClearBoth,
            ReleaseStep::Dispose,
            ReleaseStep::Destroy,
        ]
        .into_iter();
        counts.release(
            || panic!("unique owner needs no flag lookup"),
            |weak| assert_eq!(*weak, 0),
            |step, state| {
                assert_eq!(steps.next(), Some(step));
                assert_eq!(state, CacheCounts { strong: 0, weak: 0 });
            },
        );
        assert_eq!(steps.next(), None);
    }

    #[test]
    fn disposal_can_release_the_other_weak_owner() {
        let mut counts = CacheCounts { strong: 1, weak: 2 };
        let mut flags = [true, false].into_iter();
        let mut steps = [
            ReleaseStep::Strong(Decrement::Plain),
            ReleaseStep::Dispose,
            ReleaseStep::Weak(Decrement::Locked),
            ReleaseStep::Destroy,
        ]
        .into_iter();
        counts.release(
            || flags.next().unwrap(),
            |weak| *weak -= 1,
            |step, _| assert_eq!(steps.next(), Some(step)),
        );
        assert_eq!(steps.next(), None);
        assert_eq!(counts.weak, 0);
    }
}
