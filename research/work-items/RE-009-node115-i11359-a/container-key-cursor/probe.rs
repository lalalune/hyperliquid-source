// SPDX-License-Identifier: MIT
mod reader {
    #[allow(dead_code)]
    mod original {
        include!("../exchange-identifiers/keys.rs");

        pub fn measure(bytes: &[u8], budget: usize) {
            let mut d = rmp_serde::Deserializer::from_read_ref(bytes);
            d.set_max_depth(budget);
            let mut path = String::new();
            let tag = match d.deserialize_map(State(&mut path)) {
                Err(Wire::Syntax(_)) => 6,
                Err(Wire::InvalidDataRead(_)) => 1,
                Err(Wire::DepthLimitExceeded) => 8,
                x => panic!("{bytes:x?} {x:?}"),
            };
            // Observe the reader after the call without resetting its depth.
            let tail = match IgnoredAny::deserialize(&mut d) {
                Ok(_) => "ok",
                Err(Wire::DepthLimitExceeded) => "depth",
                Err(Wire::InvalidMarkerRead(_)) => "end",
                Err(Wire::TypeMismatch(_)) => "reserved",
                x => panic!("{bytes:x?} {x:?}"),
            };
            println!("{path}/{tag}/{tail}");
        }
    }
    pub use original::measure;
}

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let (budget, hex) = line.split_once(' ').unwrap();
        let bytes: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        reader::measure(&bytes, budget.parse().unwrap());
    }
}
