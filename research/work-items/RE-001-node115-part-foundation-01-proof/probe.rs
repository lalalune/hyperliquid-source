use node115_latency_pair::project_sample;
use node115_packed_date_difference::{difference, Words};
use std::io::{self, BufRead};

fn words([date_word, seconds_word, nanos_word]: [u32; 3]) -> Words {
    Words {
        date_word,
        seconds_word,
        nanos_word,
    }
}

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace().map(|x| x.parse::<u32>().unwrap());
        let flags = fields.next().unwrap();
        let mut triple = || std::array::from_fn(|_| fields.next().unwrap());
        let result = project_sample(
            triple(),
            triple(),
            triple(),
            flags,
            |left, right| {
                print!("D{left:?}-{right:?} ");
                let pair = difference(words(left), words(right)).ok_or(())?;
                Ok((pair.seconds, i32::try_from(pair.nanos).unwrap()))
            },
            |x| print!("O{} ", x.to_bits()),
        );
        match result {
            Err(()) => println!("boundary"),
            Ok(None) => println!("absent"),
            Ok(Some(p)) => println!(
                "S{} {}",
                p.observer_value.to_bits(),
                p.saved_value.to_bits()
            ),
        }
    }
}
