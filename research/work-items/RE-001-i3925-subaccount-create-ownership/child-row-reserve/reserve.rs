// MIT. Requests in bytes followed by final capacity and length at return/error.
fn main() {
    for n in 0usize..28 {
        for failures in 0..=2 {
            let mut requests = [0; 2];
            let mut cap = n;
            let mut len = n;
            let first = (2 * n).max(n + 1);
            for (i, desired) in [first, n + 1].into_iter().enumerate() {
                if i == 1 && first == desired {
                    break;
                }
                requests[i] = 96 * desired;
                if i >= failures {
                    cap = desired;
                    len += 1;
                    break;
                }
            }
            println!(
                "{} {} {} {} {} {}",
                n, failures, requests[0], requests[1], cap, len
            );
        }
    }
}
