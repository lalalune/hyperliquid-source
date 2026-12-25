// MIT. Capacity and lookup expectations for synthetic child settings.
use std::io::{self, Read, Write};
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let mut output = io::stdout().lock();
    for case in input.chunks_exact(2) {
        let n = case[0] as usize;
        let failures = case[1] as usize;
        let mut requests = Vec::new();
        let mut cap = n;
        let sizes = [2 * n, n + 1];
        for &requested in &sizes[usize::from(n <= 1)..] {
            requests.push(requested * 256);
            if requests.len() > failures {
                cap = requested;
                break;
            }
        }
        let len = n + usize::from(cap > n);
        for word in [
            requests[0],
            *requests.get(1).unwrap_or(&0),
            cap,
            len,
            n + 1,
            27 - n,
        ] {
            output.write_all(&word.to_le_bytes()).unwrap();
        }
        if len > n {
            let keys: Vec<_> = (0..len).collect();
            for query in 0..=len {
                let offset = keys
                    .iter()
                    .position(|k| *k == query)
                    .map_or(usize::MAX, |i| 256 * i);
                output.write_all(&offset.to_le_bytes()).unwrap();
            }
        }
    }
}
