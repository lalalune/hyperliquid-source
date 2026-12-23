// SPDX-License-Identifier: MIT
use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::{UserStarDexState, UserStarStateSnapshot};
use std::collections::BTreeMap;
use std::io::Read;

const BASE: usize = 0x600200000;
const TREE: usize = 1 << 63;
type Key = [u8; 20];
type Result<T> = std::result::Result<T, &'static str>;

struct Image<'a>(&'a [u8]);
impl<'a> Image<'a> {
    fn bytes(&self, off: usize, n: usize) -> Result<&'a [u8]> {
        self.0
            .get(off..off.checked_add(n).ok_or("overflow")?)
            .ok_or("short image")
    }
    fn word(&self, off: usize) -> Result<usize> {
        Ok(usize::from_le_bytes(
            self.bytes(off, 8)?.try_into().unwrap(),
        ))
    }
    fn ptr(&self, off: usize) -> Result<usize> {
        let p = self.word(off)?.checked_sub(BASE).ok_or("pointer")?;
        self.bytes(p, 0)?;
        Ok(p)
    }
    fn lookup(&self, map: usize, user: &Key) -> Result<Option<usize>> {
        let cap = self.word(map)?;
        if cap == TREE + 1 {
            return Ok(None);
        }
        if cap == TREE {
            if self.word(map + 8)? == 0 {
                return Ok(None);
            }
            let mut node = self.ptr(map + 8)?;
            let mut depth = self.word(map + 16)?;
            if depth > 63 {
                return Err("depth");
            }
            loop {
                let n =
                    u16::from_le_bytes(self.bytes(node + 0xe6, 2)?.try_into().unwrap()) as usize;
                if n > 11 {
                    return Err("node length");
                }
                let mut slot = 0;
                while slot < n {
                    match self.bytes(node + 8 + 20 * slot, 20)?.cmp(user) {
                        std::cmp::Ordering::Equal => return Ok(Some(node + 0xe8 + 2 * slot)),
                        std::cmp::Ordering::Greater => break,
                        std::cmp::Ordering::Less => slot += 1,
                    }
                }
                if depth == 0 {
                    return Ok(None);
                }
                node = self.ptr(node + 0x100 + 8 * slot)?;
                depth -= 1;
            }
        }
        let head = self.word(map + 16)?;
        let len = self.word(map + 24)?;
        if len > cap || (cap != 0 && head >= cap) {
            return Err("ring bounds");
        }
        if len == 0 {
            return Ok(None);
        }
        let start = self.ptr(map + 8)?;
        self.bytes(start, cap.checked_mul(22).ok_or("capacity")?)?;
        // Search logical order, independent of the target's split-slice strategy.
        let (mut lo, mut hi) = (0, len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let row = start + 22 * ((head + mid) % cap);
            match self.bytes(row, 20)?.cmp(user) {
                std::cmp::Ordering::Equal => return Ok(Some(row + 20)),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        Ok(None)
    }

    fn project(&self, user: &Key) -> Result<UserStarStateSnapshot> {
        let state = self.ptr(0xb00)?;
        let count = self.word(state + 0x1340)?;
        let first = self.ptr(state + 0x1338)?;
        self.bytes(first, count.checked_mul(0x510).ok_or("record count")?)?;
        let mut entries = BTreeMap::new();
        for i in 0..count {
            let d = first + i * 0x510;
            if self.word(d + 0x378)? == TREE {
                continue;
            }
            let Some(v) = self.lookup(d + 0x408, user)? else {
                continue;
            };
            let h = self.ptr(d + 0x4a0)?;
            let name = std::str::from_utf8(self.bytes(self.ptr(h + 8)?, self.word(h + 16)?)?)
                .map_err(|_| "name")?;
            let flags = match self.bytes(v, 2)? {
                [2, _] => None,
                [a @ 0..=1, b @ 0..=1] => Some(UserStarDexState {
                    is_reduce_only: *a != 0,
                    is_backstop_liquidator_deposit_allowed: *b != 0,
                }),
                _ => return Err("invalid flags"),
            };
            entries.insert(name.to_owned(), flags);
        }
        Ok(UserStarStateSnapshot {
            dex_to_state: entries.into_iter().collect(),
        })
    }
}

fn handle(data: &[u8]) -> Result<()> {
    let image = Image(data);
    let user: Key = image.bytes(0, 20)?.try_into().unwrap();
    let mut state = InfoStateSnapshot::new(ChainName::Local, 0, 0);
    state.user_star_states.insert(user, image.project(&user)?);
    let hex: String = user.iter().map(|b| format!("{b:02x}")).collect();
    let request = format!(r#"{{"type":"userStarState","user":"0x{hex}"}}"#);
    let response = InfoApiServer::new(state).handle_post(
        "127.0.0.1".parse().unwrap(),
        request.as_bytes(),
        0.0,
    );
    print!("{} {}", response.status, response.body);
    Ok(())
}

fn main() {
    let mut data = Vec::new();
    std::io::stdin().read_to_end(&mut data).unwrap();
    if let Err(reason) = handle(&data) {
        eprintln!("{reason}");
        std::process::exit(2)
    }
}
