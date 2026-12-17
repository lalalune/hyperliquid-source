use bridge::tracker_field::TrackerField;

#[repr(C)]
pub struct Writer {
    prefix: [u8; 11],
    mode: u8,
}
type Output = [u64; 3];
type Map = [u64; 7];

unsafe extern "Rust" {
    safe fn write_str(w: &mut Writer, key: &str) -> (u64, u64);
    safe fn write_map(out: &mut Output, map: &Map, w: &mut Writer);
}

#[inline(never)]
fn key(w: &mut Writer, key: &str) -> (u64, u64) {
    write_str(w, key)
}

#[inline(never)]
fn value(out: &mut Output, map: &Map, w: &mut Writer) {
    write_map(out, map, w)
}

impl bridge::tracker_field::TrackerWriter for Writer {
    type Map = Map;
    fn mode(&self) -> u8 {
        self.mode
    }
    fn write_key(&mut self, name: &'static str) -> (u64, u64) {
        key(self, name)
    }
    fn write_map(&mut self, out: &mut Output, map: &Map) {
        value(out, map, self)
    }
}

macro_rules! field {
    ($name:ident, $variant:ident) => {
        #[no_mangle]
        pub fn $name(out: &mut Output, w: &mut Writer, map: &Map) {
            TrackerField::$variant.write(out, w, map);
        }
    };
}

field!(withdrawal_signatures, WithdrawalSignatures);
field!(withdrawal_finalized_votes, WithdrawalFinalizedVotes);
field!(validator_set_signatures, ValidatorSetSignatures);
field!(validator_set_finalized_votes, ValidatorSetFinalizedVotes);
