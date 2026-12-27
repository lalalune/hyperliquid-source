mod galloc {
    #[global_allocator]
    static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
}

pub struct Timestamp([u32; 3]);
impl Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use node115_date_time_display::{render, Date, Time};
        let [packed, seconds, nanos] = self.0;
        let date =
            Date::new((packed as i32) >> 13, ((packed >> 4) & 0x1ff) as u16).ok_or(fmt::Error)?;
        f.write_str(render(date, Time::new(seconds, nanos).ok_or(fmt::Error)?).as_str())
    }
}

pub enum Order {
    Tick,
    MinimumUsd(f64),
    Minimum(String, f64),
    Margin,
    MaxPosition,
    ReduceOnly,
    Matched(f64, f64),
    Order7,
    Order8,
    Order9,
    Order10,
    Order11,
    Order12,
    Order13,
    Order14,
    Order15,
    Order16,
    Order17,
    Order18,
    Order19,
    Order20,
    Order21,
    Order22,
    Order23,
    Order24,
    Order25,
    Order26,
}
impl Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let index = match self {
            Self::Tick => 0,
            Self::MinimumUsd(x) => return write!(f, "Order must have minimum value of ${x}."),
            Self::Minimum(asset, x) => {
                return write!(f, "Order must have minimum value of {x} {asset}.")
            }
            Self::Margin => 3,
            Self::MaxPosition => 4,
            Self::ReduceOnly => 5,
            Self::Matched(a, b) => {
                return write!(
                    f,
                    "Post only order would have immediately matched, bbo was {a}@{b}."
                )
            }
            Self::Order7 => 7,
            Self::Order8 => 8,
            Self::Order9 => 9,
            Self::Order10 => 10,
            Self::Order11 => 11,
            Self::Order12 => 12,
            Self::Order13 => 13,
            Self::Order14 => 14,
            Self::Order15 => 15,
            Self::Order16 => 16,
            Self::Order17 => 17,
            Self::Order18 => 18,
            Self::Order19 => 19,
            Self::Order20 => 20,
            Self::Order21 => 21,
            Self::Order22 => 22,
            Self::Order23 => 23,
            Self::Order24 => 24,
            Self::Order25 => 25,
            Self::Order26 => 26,
        };
        f.write_str(nested::order(index).ok_or(fmt::Error)?)
    }
}

#[repr(align(16))]
/* inner */
impl Display for Inner {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let tag = match self {
            /* arms */
        };
        f.write_str(nested::eth(tag).ok_or(fmt::Error)?)
    }
}
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{self}")
    }
}

const _: () = assert!(size_of::<Error>() == 112 && align_of::<Error>() == 16);
#[no_mangle]
pub fn erased(e: &Error) -> &dyn fmt::Debug {
    e
}
