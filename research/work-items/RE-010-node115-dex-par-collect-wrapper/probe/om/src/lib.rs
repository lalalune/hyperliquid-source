use rayon::prelude::*;
pub type Key = [u8; 20];

pub struct Out(pub Vec<(Key, u64)>);

impl FromParallelIterator<(Key, u64)> for Out {
    #[inline(never)]
    fn from_par_iter<I>(iter: I) -> Self
    where
        I: IntoParallelIterator<Item = (Key, u64)>,
    {
        Out(iter.into_par_iter().collect())
    }
}

