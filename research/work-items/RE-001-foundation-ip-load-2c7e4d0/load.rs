pub struct Config {
    pub path: String,
    pub save_default: bool,
}
impl<T: DeserializeOwned + serde::Serialize + Default> FileModTimeTracker<T> {
    #[track_caller]
    fn load_existing(path: String) -> anyhow::Result<Self> {
        let modified = modified_time(&path)?;
        let value = read_from_file::<T>(&path)?;
        let _ = node115_base::build_mode::cached_arguments();
        Ok(Self {
            path,
            value,
            modified,
            checks: Cadence::fresh(),
            error: None,
        })
    }
    #[inline(never)]
    #[track_caller]
    pub fn load(config: Config) -> Self {
        use crate::{boundary::is_file, u::write_value as save};
        use node115_base::build_mode::cached_arguments;
        let save_default = config.save_default;
        if !is_file(&config.path) {
            let value = T::default();
            if save_default {
                let _ = cached_arguments();
                save(&value, &config.path).unwrap();
            } else {
                let _ = cached_arguments();
            }
            return Self {
                path: config.path,
                value,
                checks: Cadence::fresh(),
                error: None,
                modified: NaiveDateTime::UNIX_EPOCH,
            };
        }
        let fallback = config.path.clone();
        Self::load_existing(config.path).unwrap_or_else(|error| {
            report(
                LogFields::default(),
                format_args!(
                    "{}",
                    LimitedDisplay(format_args!(
                        "could not load file, using default value. Error: {error}"
                    ))
                ),
            );
            Self {
                path: fallback,
                value: T::default(),
                checks: Cadence::fresh(),
                error: Some(error),
                modified: NaiveDateTime::UNIX_EPOCH,
            }
        })
    }
}
