//! Compute-observer factory of a profiled read/write lock (#115 0x4772530).
use base::L1Map;
use observer::Observer;
use std::fmt;

pub type Limits = L1Map<&'static str, f64>;

#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Write,
}

impl fmt::Display for Access {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Access::Read => "read",
            Access::Write => "write",
        })
    }
}

/// The override for `key`, or `default` without a map or without an entry.
#[inline]
fn limit(limits: &Option<Limits>, key: &str, default: f64) -> f64 {
    match limits {
        Some(limits) => limits.get(key).copied().unwrap_or(default),
        None => default,
    }
}

#[inline(never)]
pub fn factory(
    name: &str,
    access: Access,
    primary: Option<Limits>,
    secondary: Option<Limits>,
) -> Box<dyn Fn(String) -> Observer + Send + Sync> {
    let name = name.to_owned();
    Box::new(move |action: String| {
        let key = format!("compute_{access}/{action}");
        let first = limit(&primary, &key, 0.02);
        let default = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        let second = limit(&secondary, &key, default);
        let label = format!("profiled_rw_lock/{name}/{key}");
        Observer::new(false, first, &label).sampled(second)
    })
}
