// SPDX-License-Identifier: MIT
#[path = "state.rs"]
mod model;
use model::*;
use std::{
    io,
    mem::{offset_of, size_of},
    num::NonZeroI32,
};

#[derive(Debug, PartialEq, Clone)]
enum Event {
    Header(u32, bool),
    Key(String),
    Rates([u64; 4]),
    Scalar(u64),
    Trial(i32),
}
use Event::*;

struct Trace(Vec<Event>, usize);
impl Trace {
    fn emit(&mut self, e: Event) -> Result<(), WriteError> {
        self.0.push(e);
        if self.0.len() == self.1 {
            Err(WriteError::Data(io::ErrorKind::WriteZero.into()))
        } else {
            Ok(())
        }
    }
}
impl Sink for Trace {
    fn header(&mut self, n: u32, map: bool) -> Result<Marker, WriteError> {
        self.emit(Header(n, map))?;
        Ok(Marker::Small(n as u8))
    }
    fn key(&mut self, k: &str) -> Result<(), WriteError> {
        self.emit(Key(k.into()))
    }
    fn rates(&mut self, name: &str, r: &[f64; 4]) -> Result<(), Error> {
        assert_eq!(name, "FeeRateMapSerde");
        self.emit(Rates(r.map(f64::to_bits)))
            .map_err(|_| Error::Depth)
    }
    fn scalar(&mut self, v: f64) -> Result<(), Error> {
        self.emit(Scalar(v.to_bits())).map_err(|_| Error::Depth)
    }
    fn trial(&mut self, t: &model::Trial) -> Result<(), Error> {
        self.emit(Trial(t.date.get())).map_err(|_| Error::Depth)
    }
}

#[test]
fn layout() {
    assert_eq!(size_of::<State>(), 120);
    assert_eq!(offset_of!(State, rates), 0);
    assert_eq!(offset_of!(State, b), 32);
    assert_eq!(offset_of!(State, trial), 40);
    assert_eq!(offset_of!(model::Trial, date), 64);
    assert_eq!(offset_of!(State, s), 112);
    assert_eq!(offset_of!(Writer, named), 11);
}

#[test]
fn subsets_and_first_error() {
    let mut count = 0;
    for mask in 0u32..16 {
        for named in [true, false] {
            for lane in 0..4 {
                let mut v = State {
                    rates: [-0.; 4],
                    b: -0.,
                    trial: None,
                    s: 0.,
                };
                let mut want = vec![Header(mask.count_ones(), named)];
                let mut add = |key: &str, e| {
                    if named {
                        want.push(Key(key.into()))
                    }
                    want.push(e)
                };
                if mask & 1 != 0 {
                    v.rates[lane] = [f64::NAN, f64::from_bits(1), f64::NEG_INFINITY, -3.][lane];
                    add("r", Rates(v.rates.map(f64::to_bits)));
                }
                if mask & 2 != 0 {
                    v.b = f64::NAN;
                    add("b", Scalar(v.b.to_bits()));
                }
                if mask & 4 != 0 {
                    v.trial = Some(model::Trial {
                        rates: [[0.; 4]; 2],
                        date: NonZeroI32::new(-1).unwrap(),
                    });
                    add("t", Trial(-1));
                }
                if mask & 8 != 0 {
                    v.s = f64::from_bits(1);
                    add("s", Scalar(1));
                }
                for stop in 0..=want.len() {
                    let mut trace = Trace(vec![], stop);
                    let mut sink: &mut dyn Sink = &mut trace;
                    let result = write_state(
                        &v,
                        &mut Writer {
                            buf: &mut sink,
                            options: [0; 3],
                            named,
                        },
                    );
                    if stop == 0 {
                        result.unwrap();
                        assert_eq!(trace.0, want);
                    } else {
                        assert_eq!(trace.0, want[..stop]);
                        match want[stop - 1] {
                            Header(..) | Key(_) => {
                                assert!(matches!(result, Err(Error::Write(WriteError::Data(_)))))
                            }
                            _ => assert!(matches!(result, Err(Error::Depth))),
                        }
                    }
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 640);
}
