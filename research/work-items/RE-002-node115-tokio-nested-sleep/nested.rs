#![forbid(unsafe_code)]
use std::{hint::black_box, time::Duration};
use tokio::time::sleep;

async fn wait(seconds: u64) {
    sleep(Duration::from_secs(seconds)).await;
}

async fn chain(delay: [u64; 2]) {
    wait(delay[0]).await;
}

async fn outer(words: [u64; 5], flag: u8) {
    if flag == 0 {
        wait(words[1]).await;
    } else {
        chain([words[2], words[3]]).await;
    }
}

async fn swapped(words: [u64; 5], flag: u8) {
    if flag != 0 {
        chain([words[2], words[3]]).await;
    } else {
        wait(words[1]).await;
    }
}

async fn packed(data: [u8; 41]) {
    if data[0] == 0 {
        wait(u64::from(data[1])).await;
    } else {
        chain([u64::from(data[2]), u64::from(data[3])]).await;
    }
}

#[inline(never)]
fn retain<T>(future: T) {
    black_box(std::ptr::drop_in_place::<T> as *const ());
    std::mem::forget(future);
}

#[inline(never)]
pub fn probe(words: [u64; 5], flag: u8) {
    retain(outer(words, flag));
    retain(wait(words[0]));
    retain(chain([words[0], words[1]]));
    retain(sleep(Duration::from_secs(words[0])));
    retain(swapped(words, flag));
    retain(packed([flag; 41]));
}
