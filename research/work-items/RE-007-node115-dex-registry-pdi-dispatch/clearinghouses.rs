// #115 uses the same checked access on the nonzero PDI path and the
// empty-vector panic path. The unwrap coordinate is part of the proof.
impl Exchange {
    #[inline(never)]
    pub fn dexreg_pdi_dispatch(&mut self, arg: &[u8; 20], pdi: usize) -> u64 {
        if pdi == 0 {
            return 0;
        }
        let entry = self.chs.get(pdi);
        let house = entry.ok_or(L1Err::UnknownPdi);
        let current = house.unwrap();
        let x = current.field_58;
        self.inner_2a88650(arg, if x != 0 { E(x, 0) } else { E(0, 1) }, pdi)
    }
}
