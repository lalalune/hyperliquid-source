use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let values: Vec<f64> = line.unwrap().split_whitespace()
            .map(|word| word.parse().unwrap()).collect();
        println!("{}", evm_rpc::validate_reward_percentiles(&values).is_ok());
    }
}
