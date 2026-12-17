fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut words = line.split_whitespace().map(|w| w.parse::<u64>().unwrap());
        match remainder::wait_deadline(
            words.next().unwrap(),
            words.next().unwrap(),
            words.next().unwrap(),
        ) {
            Some((sec, ns)) => println!("{sec} {ns}"),
            None => println!("none"),
        }
    }
}
