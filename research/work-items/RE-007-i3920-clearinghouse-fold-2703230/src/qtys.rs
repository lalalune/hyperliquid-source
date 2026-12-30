// Clean-room checked/saturating fee accumulator for RE-007 #3920 (0x2703230).
#[derive(Clone, Copy)]
pub struct Qty(pub u64);

impl Qty {
    pub fn sat_add(self, o: u64) -> Self {
        match self.0.checked_add(o) {
            Some(v) => Self(v),
            None => {
                ev::overflow(0);
                Self(self.0.saturating_add(o))
            }
        }
    }

    pub fn sat_add_assign(&mut self, o: u64) {
        *self = self.sat_add(o);
    }
}
