use node115_gossip_response_v2_envelope::decode_prefix;

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (limit, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let out = decode_prefix(&bytes, limit.parse().ok(), 0);
        let label = match out.result {
            Ok(_) => "ok".to_string(),
            Err(e) => match e.unexpected_variant() {
                None => "read".to_string(),
                Some(v) => format!("{} {:?} {}", v.type_name, v.allowed, v.found),
            },
        };
        println!(
            "{} {} {}",
            label,
            bytes.len() - out.remaining.len(),
            out.charged
        );
    }
}
