//! Stand-ins for the callees and second callers. MIT.
use crate::place::*;
#[inline(never)]
pub fn cap(l: &L1, ask: Ask) -> Result<(), CapError> { let n = *l.large.counts.get(&[l.chain; 20]).unwrap_or(&l.dexs.0[l.a[(l.b % 3) as usize] as usize].a[4]); match ask { Ask::None => Ok(()), Ask::Asset(a) => Err(CapError::A((a[(n % 3) as usize] ^ n).to_string(), 3)), Ask::Perp(u, b) => if b { Err(CapError::B([u[3] as u64 ^ n; 3])) } else { Err(CapError::M1) } } }
#[inline(never)]
pub fn row(asset: u64, o: &Order, id: u64, d: &Dex) -> Row { let s = asset.to_string(); let f = o.common.a[(id % 4) as usize] ^ o.common.b[(id % 6) as usize] ^ o.common.children[id as usize]; Row { coin: s.clone(), a: [id; 6], b: s.clone(), v: if f == 3 { vec![row(f, o, id, d)] } else { Vec::new() }, c: s, d: [0; 3] } }
#[inline(never)]
pub fn count(user: User, n: u64, l: &mut L1) {
    let row = l.counts.entry(user).or_default();
    row[1] = row[1].saturating_add(1);
    if n == 10 {
        l.large.total = l.large.total.saturating_add(1);
        let own = l.large.counts.entry(user).or_default();
        *own = own.saturating_add(1);
    }
}
#[inline(never)]
pub fn hash(chain: u8, height: u64, index: u64, sub: u64) -> [u8; 32] { let mut h = [chain; 32]; h[(height % 32) as usize] = index as u8; h[(sub % 32) as usize] ^= 7; h }
#[inline(never)]
pub fn others(x: &mut Exchange, user: User, l: &mut L1, events: &mut Vec<Event>, o: Order) -> Result<Response, Error> {
    cap(l, Ask::Asset([user[1] as u64, 1, l.b])).map_err(|e| Error::Cap(3, e))?;
    cap(l, Ask::None).map_err(|e| Error::Cap(4, e))?;
    count(user, l.b, l);
    events.push(Event::B(format!("{:?}", hash(2, l.b, 3, l.a[1]))));
    if l.b == 5 { return Err(unsafe { std::mem::transmute_copy::<[u64; 5], Error>(&[l.b, 1, 2, 3, 4]) }) }
    place(x, 3, o, &user, l, events)
}
