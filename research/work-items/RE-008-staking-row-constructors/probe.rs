// SPDX-License-Identifier: MIT
// Static code generation only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use types::*;
#[unsafe(no_mangle)]
pub fn queue(rows: Vec<(Time, Vec<Withdrawal>)>) -> Option<Queue> {
    Queue::from_unique_rows(rows)
}
#[unsafe(no_mangle)]
pub fn users(rows: Vec<(User, Inner)>) -> Option<Accounts> {
    Accounts::from_unique_rows(rows)
}
#[unsafe(no_mangle)]
pub fn clear(rows: Vec<(Time, Vec<Withdrawal>)>) {
    drop(rows)
}

#[unsafe(no_mangle)]
pub fn add(q: &mut Queue, t: Time, w: Vec<Withdrawal>) {
    q.insert(t, w);
}
