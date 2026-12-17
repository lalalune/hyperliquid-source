use crate::{filler, time::seconds, Error};

/// Tries at once, then after each sleep. The default sleeps are 1 ms, 50 ms and 1 s.
pub fn sleep_retry<T>(run: impl Fn() -> Result<T, Error>, name: &str, sleeps: Option<&[f64]>) -> Result<T, Error> {
    let mut last = match run() {
        Ok(value) => return Ok(value),
        Err(error) => error,
    };
    let sleeps = sleeps.unwrap_or(&[0.001, 0.05, 1.0]);
    for sleep in sleeps {
        std::thread::sleep(seconds(*sleep));
        match run() {
            Ok(value) => return Ok(value),
            Err(error) => last = error,
        }
    }
    Err(Error::msg(format!("sleep_retry retried {name} for sleep times {sleeps:?} last err {last}")))
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
