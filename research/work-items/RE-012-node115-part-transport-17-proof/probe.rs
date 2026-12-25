#[path = "../../../src/node115-tcp-frame-plan/deadline.rs"]
mod deadline;

use deadline::{ClockSample, ReadTimer};
use node115_tcp_frame_plan::next_chunk;
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let timer = match fields.next().unwrap() {
            "chunk" => {
                let length = fields.next().unwrap().parse().unwrap();
                let completed = fields.next().unwrap().parse().unwrap();
                if next_chunk(length, completed).is_none() {
                    println!("0 bypass");
                    continue;
                }
                ReadTimer::PayloadChunk
            }
            byte => ReadTimer::Header(byte.parse().unwrap()),
        };
        let mut calls = 0;
        let result = timer.deadline(|| {
            calls += 1;
            ClockSample {
                seconds: fields.next().unwrap().parse().unwrap(),
                nanos: fields.next().unwrap().parse().unwrap(),
            }
        });
        match result {
            Ok(None) => println!("{calls} bypass"),
            Ok(Some(d)) => println!("{calls} {} {}", d.seconds, d.nanos),
            Err(_) => println!("{calls} overflow"),
        }
    }
}
