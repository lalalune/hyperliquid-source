#![allow(dead_code)]
#[path = "../../../../src/info-api/src/role_cache.rs"]
mod role_cache;
use role_cache::*;
use std::{
    cell::Cell,
    future::{poll_fn, Future},
    io::{self, Read, Write},
    task::{Context, Poll, Waker},
};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    for row in data.chunks_exact(82) {
        let key: [u8; 20] = row[..20].try_into().unwrap();
        let now = CalendarTime {
            date: 0x14,
            second_of_day: 3720,
            nanosecond: 42,
        };
        let mut write = [0; 61];
        let polls = Cell::new(0u8);
        let mut peeks = 0;
        let role = {
            let mut request = std::pin::pin!(user_role(
                key,
                now,
                |k| {
                    assert_eq!(k, key);
                    peeks += 1;
                    row[20..61].try_into().unwrap()
                },
                |k| {
                    assert_eq!(k, key);
                    poll_fn(|_| {
                        polls.set(polls.get() + 1);
                        if polls.get() < 3 {
                            Poll::Pending
                        } else {
                            Poll::Ready(row[61..].try_into().unwrap())
                        }
                    })
                },
                |k, record| {
                    assert_eq!(polls.get(), 3);
                    write[..20].copy_from_slice(&k);
                    write[20..].copy_from_slice(&record);
                }
            ));
            loop {
                match request.as_mut().poll(&mut cx) {
                    Poll::Ready(value) => break value,
                    Poll::Pending => assert!((1..=2).contains(&polls.get())),
                }
            }
        };
        assert_eq!(peeks, 1);
        io::stdout().write_all(&[polls.get()]).unwrap();
        io::stdout().write_all(&role).unwrap();
        io::stdout().write_all(&write).unwrap();
    }
}
