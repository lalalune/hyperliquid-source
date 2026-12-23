//! Child 9 of 0x459d000. Nested vote-key dispatch at 0x43d10f0.
//! All descriptors refer to the caller's allocation table.
use super::{Reader, word};
use node115_abci::abci_hash::{
    signature_tracker::NATIVE_MAP_TREE_TAG,
    validator_vote_key::{
        Choice, Fields0, Fields2, Fields7, Fields9, Member, NamedMap, Pair, Pairs, VoteKey,
    },
};

const HIGH: u64 = 1 << 63;

// Unlike the raw visitor, the offline reader may receive a malformed
// owned vector. Validate its bounds before using the live prefix.
fn vector<'a>(r: &mut Reader<'a>, b: &[u8], stride: usize) -> Option<&'a [u8]> {
    let cap = word(b, 0);
    if word(b, 16) > cap || cap > (isize::MAX as u64) / stride as u64 {
        return None;
    }
    r.vector(b, stride)
}

fn text<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<&'a str> {
    std::str::from_utf8(vector(r, b, 1)?).ok()
}

fn pair<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<Pair<'a>> {
    Some([text(r, b)?, text(r, &b[24..])?])
}

// (key stride, value column, value stride, count, first child).
// The key array starts at +8 in all three layouts. The 152-byte
// members form a set. The other two layouts are maps of text keys.
#[derive(Clone, Copy)]
enum Collection {
    Members,
    Names,
    Tags,
}

impl Collection {
    fn walk<'a>(
        self,
        r: &mut Reader<'a>,
        id: u64,
        height: u64,
        parent: u64,
        edge: usize,
        remaining: &mut usize,
        out: &mut Vec<(&'a [u8], &'a [u8])>,
    ) -> Option<()> {
        let (width, values, stride, at, edges) = match self {
            Self::Members => (152, 0, 0, 0x692, 0x698),   // 0x4507490
            Self::Names => (24, 0x110, 24, 0x21a, 0x220), // 0x37c3fe0
            Self::Tags => (24, 0x114, 1, 0x112, 0x120),   // 0x37c50e0
        };
        let b = r.allocation(id)?;
        b.get(..edges)?;
        let half = |pos| u16::from_le_bytes([b[pos], b[pos + 1]]) as usize;
        let n = half(at);
        if !(1..=11).contains(&n) || word(b, 0) != parent || (parent != 0 && half(at - 2) != edge) {
            return None;
        }
        *remaining = remaining.checked_sub(n)?;
        if height != 0 {
            b.get(..edges + (n + 1) * 8)?;
        }
        for i in 0..=n {
            if height != 0 {
                self.walk(r, word(b, edges + 8 * i), height - 1, id, i, remaining, out)?;
            }
            if i < n {
                let k = 8 + i * width;
                let v = values + i * stride;
                out.push((b.get(k..k + width)?, b.get(v..v + stride)?));
            }
        }
        Some(())
    }

    fn rows<'a>(self, r: &mut Reader<'a>, field: &[u8]) -> Option<Vec<(&'a [u8], &'a [u8])>> {
        let tree = match self {
            Self::Members => field,
            Self::Names | Self::Tags if word(field, 0) == NATIVE_MAP_TREE_TAG => &field[8..],
            Self::Names | Self::Tags => {
                let stride = if matches!(self, Self::Names) { 48 } else { 32 };
                return Some(
                    r.records(field, stride)?
                        .into_iter()
                        .map(|b| b.split_at(24))
                        .collect(),
                );
            }
        };
        let mut count = usize::try_from(word(tree, 16)).ok()?;
        let mut entries = Vec::new();
        if count != 0 {
            let height = word(tree, 8);
            // Bound recursion by the minimum number of nodes at this
            // height. Never preallocate from the untrusted count.
            if height > u64::from(count.ilog2()) {
                return None;
            }
            self.walk(r, word(tree, 0), height, 0, 0, &mut count, &mut entries)?;
            if count != 0 {
                return None;
            }
        }
        Some(entries)
    }
}

fn names<'a>(r: &mut Reader<'a>, field: &[u8]) -> Option<Pairs<'a>> {
    Collection::Names
        .rows(r, field)?
        .into_iter()
        .map(|(k, v)| Some((text(r, k)?, text(r, v)?)))
        .collect()
}

fn first<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<Fields0<'a>> {
    Some(Fields0(word(b, 96), pair(r, b)?, pair(r, &b[48..])?))
}

fn second<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<Fields2<'a>> {
    Some(Fields2(
        word(b, 144),
        text(r, b)?,
        text(r, &b[24..])?,
        pair(r, &b[48..])?,
        pair(r, &b[96..])?,
    ))
}

fn seventh<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<Fields7<'a>> {
    // 0x43d29f0 uses the first string's capacity as the niche.
    let c = &b[0x68..];
    let choice = match word(c, 0).checked_sub(HIGH) {
        None => Choice::Two(pair(r, c)?),
        Some(0) => Choice::Empty,
        Some(1) => Choice::One(text(r, &c[8..])?),
        _ => return None,
    };
    let tags = Collection::Tags
        .rows(r, &b[72..])?
        .into_iter()
        .map(|(k, v)| Some((text(r, k)?, v[0])))
        .collect::<Option<Vec<_>>>()?;
    Some(Fields7(text(r, b)?, choice, pair(r, &b[24..])?, tags))
}

fn ninth<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<Fields9<'a>> {
    Some(Fields9(
        text(r, b)?,
        names(r, &b[48..])?,
        text(r, &b[24..])?,
    ))
}

fn named<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<NamedMap<'a>> {
    Some(NamedMap(text(r, b)?, names(r, &b[24..])?))
}

fn members(r: &mut Reader<'_>, field: &[u8]) -> Option<Vec<Member>> {
    // 0x4734c20 visits byte 1, the address, then byte 0.
    vector(r, field, 22)?
        .chunks_exact(22)
        .map(|item| Some((item[1], item[2..].try_into().ok()?, item[0])))
        .collect()
}

/// The untagged form (capacity below 2^63) is V8. Its payload starts
/// at the leading word. Every explicitly tagged payload starts at +8.
pub(super) fn decode<'a>(r: &mut Reader<'a>, b: &[u8]) -> Option<VoteKey<'a>> {
    use VoteKey::*;
    let key = b.get(..176)?;
    let v = &key[8..];
    Some(match word(key, 0).checked_sub(HIGH) {
        Some(0) => V0(first(r, v)?),
        Some(1) => V1(
            word(v, 120),
            pair(r, v)?,
            pair(r, &v[48..])?,
            vector(r, &v[96..], 48)?
                .chunks_exact(48)
                .map(|b| pair(r, b))
                .collect::<Option<_>>()?,
        ),
        Some(2) => V2(second(r, v)?),
        Some(3) => V3(
            word(v, 48),
            Collection::Members
                .rows(r, &v[56..])?
                .into_iter()
                .map(|(b, _)| second(r, b))
                .collect::<Option<_>>()?,
            pair(r, v)?,
        ),
        Some(4) => V4(word(key, 32), text(r, v)?),
        Some(5) => V5(word(key, 112), first(r, v)?),
        Some(6) => V6(word(key, 32), text(r, v)?),
        Some(7) => V7(seventh(r, v)?),
        None => V8(
            seventh(r, key)?,
            vector(r, &key[152..], 152)?
                .chunks_exact(152)
                .map(|b| seventh(r, b))
                .collect::<Option<_>>()?,
        ),
        Some(9) => V9(ninth(r, v)?),
        Some(10) => V10(
            ninth(r, v)?,
            vector(r, &key[88..], 56)?
                .chunks_exact(56)
                .map(|b| named(r, b))
                .collect::<Option<_>>()?,
        ),
        Some(11) => V11(word(key, 64), named(r, v)?),
        Some(12) => V12(members(r, v)?),
        _ => return None,
    })
}
