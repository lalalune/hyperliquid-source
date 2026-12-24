//! MIT. Executable check only: the state operations write a log line instead of touching a state.
use crate::*;
use code::Code;
use std::sync::{Arc, Mutex, OnceLock};

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
static ROW: Mutex<u8> = Mutex::new(0);
fn log(line: String) {
    LOG.lock().unwrap().push(line);
}

#[no_mangle]
fn node_code_key(_: &CodeTable, hash: Word) -> Vec<u8> {
    log(format!("key {:x}", hash[0]));
    vec![1; 33]
}
#[no_mangle]
fn node_get_pinned(_: &Db, key: Vec<u8>) -> Result<Option<Slice>, Error> {
    log(format!("get {}", key.len()));
    match *ROW.lock().unwrap() {
        0 => Ok(None),
        1 => Ok(Some(Slice(std::ptr::null_mut()))),
        _ => Err(Error { message: "failed".into() }),
    }
}
#[no_mangle]
fn node_replace_code(_: &mut CodeHashes, hash: &Word, code: &Bytecode) {
    log(format!("code {:x} {} refs {}", hash[0], code.0.len, Arc::strong_count(&code.0)));
}
#[no_mangle]
fn node_replace_account(_: &mut State, who: &Address, a: &Account) {
    log(format!("put {} {:x} {} {}", who[0], a.code_hash[0], a.balance[0], a.nonce));
}
#[no_mangle]
fn node_remove_account(_: &mut State, who: &Address) -> bool {
    log(format!("remove {}", who[0]));
    true
}
#[no_mangle]
fn node_remove_prefix(_: &mut Slots, prefix: &[u8]) -> usize {
    log(format!("slots {} {}", prefix[0], prefix.len()));
    0
}

pub fn check() {
    static DB: Db = Db([0; 4]);
    static STORE: Store = Store { head: [0; 8], db: &DB };
    let mut state = State {
        head: [0; 0x908],
        code_hashes: CodeHashes([0; 4]),
        codes: CodeTable { prefix: [0; 3], store: &STORE },
        middle: [0; 0x1210 - 0x948],
        slots: Slots([0; 4]),
    };
    for row in 0..3 {
        *ROW.lock().unwrap() = row;
        for len in [None, Some(0), Some(5)] {
            for code_hash in [ZERO, KECCAK_EMPTY, [7; 4]] {
                for (balance, nonce) in [(0, 0), (3, 0), (0, 4)] {
                    let code = len.map(|len| {
                        Bytecode(Arc::new(Code { head: [0; 7], bytes: std::ptr::null(), len, hash: OnceLock::new() }))
                    });
                    let held = code.clone();
                    let info = AccountInfo { balance: [balance, 0, 0, 0], code_hash, nonce, code };
                    let out = put_account(&mut state, &[9; 20], info);
                    let refs = held.map_or(0, |code| Arc::strong_count(&code.0));
                    let ops = std::mem::take(&mut *LOG.lock().unwrap()).join("; ");
                    println!("{row} {ops} | {:x} {} {} refs {refs}", out.code_hash[0], out.balance[0], out.nonce);
                }
            }
        }
    }
}
