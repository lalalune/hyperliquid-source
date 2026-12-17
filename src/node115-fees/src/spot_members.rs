//! Paired pricing using the same +0x58 index as the suppression path.
use crate::{
    spot_books::Book,
    spot_exclusion::{Exclusions, InvalidNode},
    spot_index::{IndexError, SpotIndex},
    spot_levels::LevelError,
    spot_routes::SpotRoutes,
    vlm::SpotQuote,
};

pub struct MemberBooks<'a, B: ?Sized = [Book]> {
    pub books: &'a B,
    pub exclusions: Exclusions<'a>,
    /// +0xe8, distinct from the +0x130 suppression records.
    pub groups: &'a [[u8; 160]],
    pub index: SpotIndex<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    Tree(InvalidNode),
    MissingBook(u64),
    Level(LevelError),
    Index(IndexError),
}

fn word(row: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(row[at..at + 8].try_into().unwrap())
}

/// A stable view of the +8 book vector, indexed by pair.
pub trait BookSource {
    fn load(&self, pair: u64) -> Result<Book, ReadError>;
}

impl<T: AsRef<[Book]> + ?Sized> BookSource for T {
    fn load(&self, pair: u64) -> Result<Book, ReadError> {
        self.as_ref()
            .get(pair as usize)
            .copied()
            .ok_or(ReadError::MissingBook(pair))
    }
}

pub struct PhysicalBooks<'a> {
    pub records: &'a [[u8; 288]],
    pub resolve: &'a dyn Fn(u64) -> Option<&'a [u8]>,
}

impl BookSource for PhysicalBooks<'_> {
    fn load(&self, pair: u64) -> Result<Book, ReadError> {
        let record = self
            .records
            .get(pair as usize)
            .ok_or(ReadError::MissingBook(pair))?;
        Book::from_record(record, self.resolve).map_err(ReadError::Level)
    }
}

impl<B: BookSource + ?Sized> MemberBooks<'_, B> {
    fn members(
        &self,
        routes: &SpotRoutes<'_>,
        first: &SpotIndex<'_>,
        token: u64,
    ) -> Result<Option<[u64; 2]>, IndexError> {
        let Some(link) = first.find_row(routes.first, token, 8)? else {
            return Ok(None);
        };
        let group = word(link, 16);
        Ok(self
            .index
            .find_row(self.groups, group, 152)?
            .map(|row| [word(row, 24), word(row, 56)]))
    }

    /// Coherent immutable pair lists and reverse maps as in book_price.
    /// The target repeats its probes inside the paired helpers.
    pub fn price(
        &self,
        routes: &SpotRoutes<'_>,
        first: &SpotIndex<'_>,
        pair: u64,
    ) -> Result<u64, ReadError> {
        let token = word(&routes.pairs[pair as usize], 0);
        let members = if self.exclusions.contains(token).map_err(ReadError::Tree)? {
            None
        } else {
            self.members(routes, first, token)
                .map_err(ReadError::Index)?
        };
        routes.try_book_price(pair, |_| members, |id| self.books.load(id))
    }

    /// Propagate the first invalid physical lookup across the infallible
    /// price callback, skipping any later book reads after an error.
    pub fn value(
        &self,
        routes: &SpotRoutes<'_>,
        indices: &[SpotIndex<'_>; 3],
        asset: u64,
        amount: u64,
    ) -> Result<SpotQuote, ReadError> {
        let mut error = None;
        let quote = routes
            .indexed_value(indices, asset, amount, |pair| {
                if error.is_some() {
                    return 0;
                }
                self.price(routes, &indices[0], pair).unwrap_or_else(|e| {
                    error = Some(e);
                    0
                })
            })
            .map_err(ReadError::Index)?;
        error.map_or(Ok(quote), Err)
    }
}
