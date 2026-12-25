// SPDX-License-Identifier: MIT
//! One action that the node itself runs at the end of a block (0x2c70fe0, 0x5601970, 0x5601be0), with stand-in callees.
use errm::Error;
use std::hint::black_box;

pub type User = [u8; 20];
pub type Hash = [u8; 32];

/// 0x421dc00 compares this byte with 2; the number of variants is not known.
#[derive(Clone, Copy)]
pub enum Chain {
    A,
    B,
    C,
    D,
}

/// Offsets: action counter +0, block time +0x28, chain +0xb9a or +0x170a. The file is compiled once for each layout.
#[repr(C)]
pub struct Context {
    pub action_index: Option<u64>,
    pub head: [u64; 3],
    pub time: u64,
}

#[repr(C)]
pub struct Exchange {
    pub context: Context,
    pub body: [u8; super::BODY],
    pub chain: Chain,
}

pub struct Part(pub [u64; 5]);
impl Drop for Part {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(self.0[0]) == 77 {
            panic!("part");
        }
    }
}
/// 0xf0 bytes; the variants only give the drop glue some size.
pub enum Action {
    Rows(Vec<Part>, Vec<Vec<u64>>, Option<String>),
    Text(String, Vec<String>, Option<Box<Part>>),
    Plain([u64; 29]),
}

/// 0x80 bytes with the tag in byte 0. The error has tag 15 there, there are fifteen other tags.
#[rustfmt::skip]
pub enum Response { Default([u64; 15]), R1([u8; 20]), R2, R3, R4, R5, R6, R7, R8, R9, R10, R11, R12, R13, R14, Error(Error) }
/// 40 bytes. Dropping it cannot panic: the exception table has no entry for that call.
#[rustfmt::skip]
pub enum Reply { Rows(Vec<Vec<u64>>), Text(String), Texts(Vec<String>), D3([u64; 4]), D4, D5([u8; 20]), D6, D7, D8, D9, D10, D11, D12, D13, D14, Error(String) }

/// 0x130 bytes.
pub struct Row {
    pub action: Action,
    pub reply: Reply,
    pub user: User,
}

pub enum Source {
    Block(Hash),
    Other(u8),
}

/// 0x421dc00.
#[inline(never)]
fn action_hash(chain: Chain, time: u64, height: u64, index: u64) -> Hash {
    black_box((chain, time, height, index));
    if black_box(index) == 77 {
        panic!("index");
    }
    black_box([chain as u8; 32])
}

/// Stands for the central router 0x2bda7c0. The hash reaches it and is not used; public, so that its signature stays.
#[inline(never)]
pub fn central(ex: &mut Exchange, user: &User, action: &Action, _hash: Hash, replay: bool, source: &Source) -> Response {
    black_box((&mut *ex, user, action, replay, source));
    if ex.context.time == 77 {
        panic!("run");
    }
    black_box(Response::R2)
}

/// 0x2c69220, 0x55f4760, 0x55f4d60.
#[inline(never)]
fn run(ex: &mut Exchange, user: &User, action: &Action, hash: Hash, replay: bool, nonce: Option<u64>, source: &Source) -> Response {
    black_box((&mut *ex, nonce));
    let r = central(ex, user, action, hash, replay, source);
    black_box(&mut *ex);
    r
}

/// Stands for 0x22ec9b0, the other caller.
#[inline(never)]
fn run_signed(ex: &mut Exchange, user: &User, action: &Action, nonce: u64) -> Response {
    let hash = action_hash(ex.chain, ex.context.time, nonce, 1);
    run(ex, user, action, hash, true, Some(nonce), &Source::Other(3))
}

/// 0x25f77a0, 0x4e4c690.
#[inline(never)]
fn describe(e: &Error, short: bool) -> String {
    black_box((e, short));
    if black_box(short) {
        panic!("describe");
    }
    String::new()
}

/// 0x36aec00.
#[inline(never)]
pub fn data(r: Response, short: bool) -> Reply {
    black_box((&r, short));
    if black_box(short) {
        panic!("data");
    }
    Reply::D4
}

impl Context {
    fn hash(&self, chain: Chain) -> Hash {
        if let Some(i) = self.action_index {
            action_hash(chain, self.time, i, 0)
        } else {
            [0; 32]
        }
    }
}

fn advance(ex: &mut Option<u64>) {
    match ex {
        Some(i) => *i = i.saturating_add(1),
        None => *ex = Some(1),
    }
}

fn reply_of(r: Response) -> Reply {
    match r {
        Response::Error(e) => Reply::Error(describe(&e, false)),
        r => data(r, false),
    }
}

fn run_block_action(ex: &mut Exchange, user: &User, action: Action, hash: &Hash) -> Row {
    let own = ex.context.hash(ex.chain);
    let result = run(ex, user, &action, own, false, None, &Source::Block(*hash));
    let reply = reply_of(result);
    advance(&mut ex.context.action_index);
    base::is_debug();
    Row { action, reply, user: *user }
}

#[inline(never)]
fn forget(r: Option<Row>) -> bool {
    r.is_some()
}
#[inline(never)]
fn forget_parts(a: Option<Action>, r: Option<Reply>, e: Option<Error>) -> bool {
    a.is_some() && r.is_some() && e.map(|e| describe(&e, true)).is_some()
}

/// Stands for 0x2c71250 and its copies: two calls each.
#[inline(never)]
fn end_block(ex: &mut Exchange, users: &[User], mut actions: Vec<Action>, hash: &Hash, out: &mut Vec<Row>) {
    if let Some(a) = actions.pop() {
        out.push(run_block_action(ex, &users[0], a, hash));
    }
    for (u, a) in users.iter().zip(actions) {
        out.push(run_block_action(ex, u, a, hash));
    }
}

#[inline(never)]
pub fn keep() -> Vec<*const ()> {
    vec![
        end_block as *const (),
        run_signed as *const (),
        forget as fn(Option<Row>) -> bool as *const (),
        forget_parts as fn(Option<Action>, Option<Reply>, Option<Error>) -> bool as *const (),
    ]
}
