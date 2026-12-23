use global_constants::ChainName;
use info_api::handler::{InfoApiServer, InfoStateSnapshot};
use info_api::response::extended::UserRoleReply;
use std::{
    collections::BTreeMap,
    io::{self, Read},
    net::Ipv4Addr,
};

fn word(buf: &[u8], pos: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(pos..pos + 8)?.try_into().ok()?))
}

// Merge into a fresh snapshot after higher-priority roles have been populated.
// Only admit the empty and singleton paths compared with the native lookup.
fn attach_ust(
    snapshot: &mut InfoStateSnapshot,
    compact: &[u8],
    allocations: &BTreeMap<u64, &[u8]>,
) -> Option<()> {
    if compact.len() != 0x42c8 || word(compact, 0x28)? != snapshot.height {
        return None;
    }
    let table = &compact[0x968..0x9b0];
    match word(table, 16)? {
        0 => (),
        1 => {
            let id = word(table, 8)?;
            if id == 0 {
                return None;
            }
            let row = allocations.get(&id)?.get(..0x60)?;
            let address = row[0x48..0x5c].try_into().ok()?;
            snapshot
                .user_roles
                .entry(address)
                .or_insert(UserRoleReply::User);
        }
        _ => return None,
    }
    Some(())
}

// Offline fixture framing: compact image, allocation identifier, byte length,
// allocation, then the raw POST body. No sockets.
fn main() {
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let (compact, frame) = input.split_at(0x42c8);
    let id = word(frame, 0).unwrap();
    let (rows, body) = frame[16..].split_at(word(frame, 8).unwrap() as usize);
    let mut snapshot = InfoStateSnapshot::new(ChainName::Mainnet, 41, 0);
    if attach_ust(&mut snapshot, compact, &BTreeMap::from([(id, rows)])).is_none() {
        println!("unavailable");
        return;
    }
    let reply = InfoApiServer::new(snapshot).handle_post(Ipv4Addr::LOCALHOST.into(), body, 0.0);
    println!("{} {}", reply.status, reply.body);
}
