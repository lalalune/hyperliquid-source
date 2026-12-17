//! Direct or cached value selection at node #115 0x565c340.

/// The file's concrete payload and metadata can vary by caller.
pub enum FileValue<'a, File, T> {
    Tracked(&'a File),
    Direct(&'a T),
}

impl<'a, File, T> FileValue<'a, File, T> {
    /// Preserve the last usable value after a failed reload. Only the tracked
    /// case reads the cache. Report an outstanding failure on every access.
    pub fn resolve(
        &self,
        cached: impl FnOnce(&'a File) -> (&'a T, Option<&'a anyhow::Error>),
        report: impl FnOnce(&anyhow::Error),
    ) -> &'a T {
        match self {
            Self::Direct(value) => value,
            Self::Tracked(file) => {
                let (value, error) = cached(file);
                if let Some(error) = error {
                    report(error);
                }
                value
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_value_bypasses_cache_and_reporter() {
        let value = String::from("direct");
        let source = FileValue::<(), _>::Direct(&value);
        let got = source.resolve(|_| panic!("cache read"), |_| panic!("unexpected report"));
        assert!(std::ptr::eq(got, &value));
    }

    #[test]
    fn tracked_value_survives_repeated_reports() {
        let record = (String::from("cached"), anyhow::anyhow!("decode"));
        let source = FileValue::Tracked(&record);
        let mut reports = 0;
        for failed in [false, true, true, false] {
            let got = source.resolve(
                |(value, error)| (value, failed.then_some(error)),
                |error| {
                    assert!(std::ptr::eq(error, &record.1));
                    reports += 1;
                },
            );
            assert!(std::ptr::eq(got, &record.0));
        }
        assert_eq!(reports, 2);
    }
}
