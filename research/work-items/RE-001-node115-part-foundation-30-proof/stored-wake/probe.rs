fn main() {
    for line in std::io::stdin().lines() {
        let row = line.unwrap();
        let mut words = row.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let mut next = || words.next().unwrap();
        let plan = remainder::wait_plan((next(), next()), (next(), next()), next());
        print!("{} {} ", plan.wake_ns, u8::from(plan.wake_is_max));
        match plan.deadline {
            Some((s, ns)) => println!("{s} {ns}"),
            None => println!("none"),
        }
    }
}
