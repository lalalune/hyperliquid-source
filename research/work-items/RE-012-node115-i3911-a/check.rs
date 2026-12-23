mod body;
use body::{Body, Host};
use node115_owned_tcp_receive::Outcome;
use std::{task::Poll, time::Duration};

#[derive(Default)]
struct Input {
    data: Vec<u8>,
    at: usize,
    stop: char,
    log: Vec<String>,
}
impl Host for Input {
    type Error = ();
    fn arm(&mut self, d: Duration) {
        self.log.push(format!("arm{}", d.as_secs()));
    }
    fn poll_elapsed(&mut self) -> Poll<()> {
        self.log.push("timer".into());
        if self.stop == 't' {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
    fn progress(&mut self, n: u64, len: u64) {
        self.log.push(format!("warn{n}/{len}"));
    }
    fn read(&mut self, remaining: usize) -> Poll<Result<&[u8], ()>> {
        self.log.push(format!("read{remaining}"));
        let start = self.at;
        if start == self.data.len() {
            return match self.stop {
                'p' | 't' => Poll::Pending,
                'x' => Poll::Ready(Err(())),
                'e' => Poll::Ready(Ok(&[])),
                _ => panic!("script exhausted"),
            };
        }
        self.at = (start + remaining).min(self.data.len());
        Poll::Ready(Ok(&self.data[start..self.at]))
    }
}
fn main() {
    let mut args = std::env::args().skip(1);
    let len: u32 = args.next().unwrap().parse().unwrap();
    let mut body = Body::raw(len, 9_000_000).unwrap();
    let mut input = Input::default();
    for (i, arg) in args.enumerate() {
        let (n, end) = arg.split_at(arg.len() - 1);
        input
            .data
            .extend(std::iter::repeat_n(i as u8 + 1, n.parse().unwrap()));
        input.stop = end.chars().next().unwrap();
        let before = body.requested;
        let status = match body.poll(&mut input) {
            Poll::Pending => "pending",
            Poll::Ready(Outcome::Complete { payload, .. }) => {
                assert_eq!(payload, input.data);
                "ok"
            }
            Poll::Ready(Outcome::Timeout) => "timeout",
            Poll::Ready(Outcome::Error(())) => "io",
            Poll::Ready(Outcome::Eof) => "eof",
            other => panic!("{other:?}"),
        };
        assert_eq!(input.at, input.data.len());
        println!(
            "{} +{} {}",
            input.log.join(","),
            body.requested - before,
            status
        );
        input.log.clear();
        if status != "pending" {
            assert_eq!(body.poll(&mut input), Poll::Ready(Outcome::Finished));
            assert!(input.log.is_empty());
        }
    }
}
