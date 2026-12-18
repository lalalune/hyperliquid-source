// MIT. Cap update caller, node #115. Keep the observed unwrap Location.
use super::House;
use support::L1Error;

#[inline(always)]
pub fn lookup(houses: &mut [House], pdi: usize) -> &mut House {
    let candidate = houses.get_mut(pdi);
    use L1Error::UnknownPdi;
    if let Some(house) = candidate {
        // Eager construction and successful lookup cleanup.
        let error = UnknownPdi;
        drop(error);
        house
    } else {
        // The Location record fixes the method token at 17:33.
        #[allow(clippy::unnecessary_literal_unwrap)]
                Err(UnknownPdi).unwrap()
    }
}
