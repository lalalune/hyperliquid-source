//! Offline trace driver. The asserted edges end before unwind cleanup.
use node115_replica_end_height::Error;
use startup_local_115::*;
use std::{
    cell::RefCell,
    io,
    panic::{self, AssertUnwindSafe},
};
type Trace = RefCell<Vec<String>>;

struct Owner<'a>(&'a Trace, &'static str);
impl Drop for Owner<'_> {
    fn drop(&mut self) {
        self.0.borrow_mut().push(self.1.into());
    }
}
struct Probe<'a>(&'a Trace, Option<u64>);
impl LocalState for Probe<'_> {
    type State = u64;
    fn replica_end(&mut self) -> Result<u64, Error> {
        self.0.borrow_mut().push("probe".into());
        self.1.ok_or(Error::NoEndHeights)
    }
    fn load(&mut self, h: u64) -> u64 {
        self.0.borrow_mut().push(format!("load={h}"));
        73
    }
}
fn main() {
    panic::set_hook(Box::new(|_| {}));
    for line in io::stdin().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let a = fields.next().unwrap().parse().unwrap();
        let b = fields.next().unwrap().parse().unwrap();
        let h = fields.next().unwrap().parse().unwrap();
        let end = fields.next().unwrap();
        let trace = Trace::default();
        let mut io = Probe(
            &trace,
            if end == "-" {
                None
            } else {
                Some(end.parse().unwrap())
            },
        );
        let inputs = Inputs {
            first: Owner(&trace, "release10"),
            second: Owner(&trace, "release18"),
        };
        let result = panic::catch_unwind(AssertUnwindSafe(|| begin(a, b, h, 7, inputs, &mut io)));
        let mut events = trace.borrow().clone();
        match &result {
            Ok(Step::OtherChild { flag: 7, .. }) => events.push("child".into()),
            Ok(Step::ContinueLocal {
                state: 73, height, ..
            }) if *height == h => events.push("continue".into()),
            Ok(Step::Complete(73)) => events.push("complete".into()),
            Err(err) => {
                events.retain(|s| !s.starts_with("release"));
                events.push(err.downcast_ref::<String>().unwrap().clone());
            }
            _ => panic!("unexpected result"),
        }
        println!("{}", events.join(","));
    }
}
