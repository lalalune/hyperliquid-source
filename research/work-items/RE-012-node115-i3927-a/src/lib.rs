//! State-zero dispatch in the inner startup poll. Effects stop at the next
//! child boundary. The two owned inputs represent the references at +10/+18.
use node115_replica_end_height::{Error, latest_end_height};
use std::path::Path;

pub trait LocalState {
    type State;
    fn replica_end(&mut self) -> Result<u64, Error>;
    fn load(&mut self, starting_height: u64) -> Self::State;
}

pub struct Directory<'a, F> {
    pub replica_root: &'a Path,
    pub load: F,
}

impl<T, F: FnMut(u64) -> T> LocalState for Directory<'_, F> {
    type State = T;

    fn replica_end(&mut self) -> Result<u64, Error> {
        latest_end_height(self.replica_root)
    }

    fn load(&mut self, height: u64) -> T {
        (self.load)(height)
    }
}

#[derive(Debug)]
pub struct Inputs<A, B> {
    pub first: A,
    pub second: B,
}

#[derive(Debug)]
pub enum Step<T, A, B> {
    OtherChild {
        inputs: Inputs<A, B>,
        flag: u8,
    },
    ContinueLocal {
        state: T,
        height: u64,
        inputs: Inputs<A, B>,
    },
    Complete(T),
}

pub fn begin<S: LocalState, A, B>(
    selector: u8,
    mode: u8,
    height: u64,
    flag: u8,
    inputs: Inputs<A, B>,
    io: &mut S,
) -> Step<S::State, A, B> {
    if selector & 1 != 0 {
        return Step::OtherChild { inputs, flag };
    }
    if mode == 1
        && let Ok(end) = io.replica_end()
    {
        assert!(
            height >= end,
            "invalid starting height={height} last_applied_height={end}"
        );
    }
    let state = io.load(height);
    if mode == 0 {
        Step::ContinueLocal {
            state,
            height,
            inputs,
        }
    } else {
        drop(inputs.second);
        drop(inputs.first);
        Step::Complete(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        panic::{AssertUnwindSafe, catch_unwind},
        path::PathBuf,
    };
    #[test]
    fn filesystem_before_loader() {
        let base = PathBuf::from(std::env::var_os("FIXTURE").unwrap());
        let mut loads = Vec::new();
        let mut attempt = |h| {
            let mut io = Directory {
                replica_root: &base,
                load: |n| {
                    loads.push(n);
                    73
                },
            };
            catch_unwind(AssertUnwindSafe(|| {
                begin(
                    0,
                    1,
                    h,
                    0,
                    Inputs {
                        first: (),
                        second: (),
                    },
                    &mut io,
                )
            }))
        };
        assert!(matches!(attempt(0), Ok(Step::Complete(73))));
        for index in 0..6 {
            let date = base.join(format!("{index}/date"));
            fs::create_dir_all(&date).unwrap();
            let name = if index == 0 { "999" } else { "broken" };
            fs::write(date.join(name), b"line\n").unwrap();
        }
        // Five bad names exhaust the sample. The sixth cannot veto a load.
        assert!(matches!(attempt(1), Ok(Step::Complete(73))));
        let date = base.join("5/date");
        fs::remove_file(date.join("broken")).unwrap();
        fs::write(date.join("40"), b"a\nb\nc").unwrap();
        fs::write(date.join("99.lz4"), b"\n").unwrap();
        let err = attempt(41).unwrap_err();
        assert_eq!(
            err.downcast_ref::<String>().unwrap(),
            "invalid starting height=41 last_applied_height=42"
        );
        assert!(matches!(attempt(42), Ok(Step::Complete(73))));
        assert_eq!(loads, [0, 1, 42]);
    }
}
