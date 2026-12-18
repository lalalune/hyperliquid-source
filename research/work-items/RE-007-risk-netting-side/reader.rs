// SPDX-License-Identifier: MIT
impl Position {
    #[inline(always)]
    fn empty(leverage: Leverage) -> Self {
        Self { leverage, size: 0, fields: [0; 4], table: 0 }
    }
    #[inline(always)]
    fn reset(&mut self, table: u32) {
        self.size = 0;
        self.table = table;
        self.fields = [0; 4];
    }
}

const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Account, first) == 0);
    assert!(offset_of!(prior::MapWithTotal, map) == 0);
    assert!(offset_of!(Account, extra) == 72);
    assert!(offset_of!(State, meta) == 0);
    assert!(offset_of!(Position, fields) == 24);
    assert!(offset_of!(Position, table) == 56);
};

#[inline(never)]
#[no_mangle]
pub fn position(a: &Account, asset: usize, state: &State) -> Position {
    a.first.map.get(&asset).copied().unwrap_or_else(|| {
        let state = &state.meta;
        let mut row = Position::empty(assets::perp_default_leverage_420adb0(asset, state));
        let info = if asset / 10000 == state.pdi {
            state.universe.get(asset % 10000)
        } else {
            None
        };
        row.reset(info.unwrap().margin_table_id);
        row
    })
}
