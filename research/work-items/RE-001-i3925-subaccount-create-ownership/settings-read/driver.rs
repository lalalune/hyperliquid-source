// MIT. Single-threaded fixture boundary for the external table.
include!("lookup.rs");
use std::io::{self, Read, Write};

static mut ROW: *const Stored = std::ptr::null();
static mut CALLS: u8 = 0;
#[export_name = "find"]
unsafe fn fixture(_: &u64, _: &[u8; 20]) -> *const Stored {
    CALLS += 1;
    ROW
}

fn main() {
    assert_eq!(size_of::<Settings>(), 120);
    let mut input = Vec::new();
    io::stdin().read_to_end(&mut input).unwrap();
    let state = State {
        prefix: [0; 104],
        defaults: [2., 3., 4., 5.],
        gap: [0; 40],
        index: 0,
    };
    let mut output = io::stdout().lock();
    for case in input.chunks(25) {
        let kind = u32::from_le_bytes(case[21..].try_into().unwrap());
        let row = Stored {
            enabled: case[20] as u64 | 0x100,
            value: Settings {
                base: [6., 7., 8., 9., 10.],
                extra: NonZeroU32::new(kind).map(|kind| Extra {
                    values: [11., 12., 13., 14., 15., 16., 17., 18.],
                    kind,
                }),
                last: 19.,
            },
        };
        // The pointer stays valid for this synchronous call only.
        let (value, calls) = unsafe {
            ROW = if case[20] == 2 {
                std::ptr::null()
            } else {
                &row
            };
            CALLS = 0;
            let value = settings(&state, case[..20].try_into().unwrap());
            (value, CALLS)
        };
        output.write_all(&[calls]).unwrap();
        let extra = value.extra.map(|x| x.values).unwrap_or_default();
        for n in value.base.into_iter().chain(extra) {
            output.write_all(&n.to_le_bytes()).unwrap();
        }
        output
            .write_all(&value.extra.map_or(0, |x| x.kind.get()).to_le_bytes())
            .unwrap();
        output.write_all(&value.last.to_le_bytes()).unwrap();
    }
}
