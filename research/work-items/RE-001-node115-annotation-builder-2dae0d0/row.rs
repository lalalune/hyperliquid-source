
use alt_state_decode::exch::{Annotation, Perp};

pub fn annotations(rows: Vec<(Perp, Annotation)>) -> Option<small_map::SmallMap<Perp, Annotation>> {
    small_map::build(rows)
}
