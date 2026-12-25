// MIT. Model the creation caller for a full, nonempty reverse map.
// The allocator outcome is supplied per attempt. Count attempted byte sizes,
// then report capacity, row length and index length at the stopping point.
fn main() {
    let mut args = std::env::args()
        .skip(1)
        .map(|s| s.parse::<usize>().unwrap());
    let len = args.next().unwrap();
    let available = args.next().unwrap();
    let failures = args.next().unwrap();
    let mut capacity = len;
    let mut attempts = Vec::new();
    if available > len + 1 {
        attempts.push(available * 48);
        if failures == 0 {
            capacity = available;
        }
    }
    if capacity == len {
        attempts.push((len + 1) * 48);
        if failures < attempts.len() {
            capacity += 1;
        }
    }
    let rows = len + usize::from(capacity > len);
    println!("{capacity} {rows} {} {attempts:?}", len + 1);
}
