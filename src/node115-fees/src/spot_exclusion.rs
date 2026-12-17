//! Exclusion before the two member lookups at #115 0x3c115a2.
use crate::{spot_books::Book, spot_routes::SpotRoutes};

/// Root and height from spot +0x210 and +0x218. Resolve only visited
/// pointers, with the target's original node-relative offsets.
pub struct Exclusions<'a> {
    pub root: u64,
    pub height: u64,
    pub resolve: &'a dyn Fn(u64) -> Option<&'a [u8]>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidNode(pub u64);

impl Exclusions<'_> {
    pub fn contains(&self, token: u64) -> Result<bool, InvalidNode> {
        let mut address = self.root;
        if address == 0 {
            return Ok(false);
        }
        for level in (0..=self.height).rev() {
            let invalid = move || InvalidNode(address);
            let node = (self.resolve)(address).ok_or_else(invalid)?;
            let count =
                u16::from_le_bytes(node.get(98..100).ok_or_else(invalid)?.try_into().unwrap());
            if count > 11 {
                return Err(invalid());
            }
            let word = |at: usize| -> Result<u64, InvalidNode> {
                Ok(u64::from_le_bytes(
                    node.get(at..at + 8)
                        .ok_or_else(invalid)?
                        .try_into()
                        .unwrap(),
                ))
            };
            let mut edge = 0;
            while edge < usize::from(count) {
                match token.cmp(&word(8 + edge * 8)?) {
                    std::cmp::Ordering::Equal => return Ok(true),
                    std::cmp::Ordering::Less => break,
                    std::cmp::Ordering::Greater => edge += 1,
                }
            }
            if level == 0 {
                break;
            }
            address = word(104 + edge * 8)?;
            if address == 0 {
                return Err(invalid());
            }
        }
        Ok(false)
    }

    /// An excluded token still receives its ordinary book price.
    pub fn price(
        &self,
        routes: &SpotRoutes<'_>,
        pair: u64,
        books: &[Book],
        members: impl FnOnce(u64) -> Option<[u64; 2]>,
    ) -> Result<u64, InvalidNode> {
        let token = u64::from_le_bytes(routes.pairs[pair as usize][..8].try_into().unwrap());
        let excluded = self.contains(token)?;
        Ok(routes.book_price(
            pair,
            books,
            |key| if excluded { None } else { members(key) },
        ))
    }
}
