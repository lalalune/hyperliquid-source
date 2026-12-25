use node115_funding_read_reset::{CollectedPremium as P, FoldError};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut it = line.split_whitespace().map(|s| s.parse::<u64>().unwrap());
        let books = (0..it.next().unwrap()).collect::<Vec<_>>();
        let mut list = || {
            let n = it.next().unwrap();
            it.by_ref().take(n as usize).collect::<Vec<_>>()
        };
        let oracles = list();
        let assets = list();
        let excluded = list().into_iter().collect();
        let folder = list()
            .chunks_exact(3)
            .map(|r| P {
                key: r[0],
                tag: r[1],
                word: r[2],
            })
            .collect();
        let answers = list();
        let mut calls = 0;
        let result = P::fold(
            folder,
            &assets,
            &excluded,
            &books,
            &oracles,
            |key, index, oracle| {
                print!("call {key} {oracle} {index} ");
                let i = calls * 2;
                calls += 1;
                Ok::<_, ()>((answers[i] != 0).then(|| f64::from_bits(answers[i + 1])))
            },
        );
        match result {
            Ok(rows) => {
                print!("ok");
                for r in rows {
                    print!(" {} {} {}", r.key, r.tag, r.word);
                }
                println!();
            }
            Err(FoldError::Book { index, len }) => println!("A {index} {len}"),
            Err(FoldError::Oracle { index, len }) => println!("B {index} {len}"),
            Err(_) => unreachable!(),
        }
    }
}
