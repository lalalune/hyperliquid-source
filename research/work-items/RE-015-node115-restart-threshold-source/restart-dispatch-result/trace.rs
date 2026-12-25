use dispatch::{diagnostic, report_failure};
fn main() {
    for line in std::io::stdin().lines() {
        let v: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|x| x.parse().unwrap())
            .collect();
        let (mut read, mut released) = (0, 0);
        let (tag, payload) = match v[..] {
            [word, workers, kind] => {
                match report_failure(word.try_into().unwrap(), workers, |addr| {
                    read = addr;
                    kind as u8
                }) {
                    Ok(()) => {
                        released = word;
                        (0, 0)
                    }
                    Err(error) => (1, error.get()),
                }
            }
            [tag, payload] => (tag as u8, payload),
            _ => unreachable!(),
        };
        println!(
            "{read} {released} {}",
            diagnostic(tag, payload).map_or(0, |e| e.get())
        );
    }
}
