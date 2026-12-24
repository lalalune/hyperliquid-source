use chrono::NaiveDate;
use std::{
    fmt,
    fs::{File, OpenOptions},
    hint::black_box,
    io::{self, BufWriter, Write},
};

/// Opens its file on first use. 0x50 bytes. What the last three words hold is not known.
pub struct Liner {
    file: Option<BufWriter<File>>,
    path: String,
    rest: [u64; 3],
}

impl Liner {
    /// Stand-in for 0x14c3b30.
    #[inline(never)]
    pub fn new(path: String) -> Self {
        unsafe { crate::opaque(path.as_ptr()) };
        Self {
            path,
            file: None,
            rest: black_box([1, 2, 3]),
        }
    }

    /// 0x14c3950. Private, so that a caller in another crate reaches it without the GOT.
    #[inline(never)]
    fn file(&mut self) -> &mut BufWriter<File> {
        let path = &self.path;
        self.file.get_or_insert_with(|| {
            let file = OpenOptions::new().append(true).create(true).open(path.clone());
            BufWriter::with_capacity(
                0x4000,
                file.unwrap_or_else(|err| panic!("could not open {path}: {err}")),
            )
        })
    }

    pub fn flush(&mut self) {
        if let Err(err) = self.file().flush() {
            drop(err);
        }
    }

    #[inline(never)]
    pub fn line(&mut self, data: &[u8]) {
        black_box(self.rest);
        if let Err(err) = self.file().write_all(data) {
            drop(err);
        }
    }
}

impl Drop for Liner {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Stand-in for the date display at 0x150ce90.
pub struct Day(pub NaiveDate);

impl fmt::Display for Day {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", black_box(self.0))
    }
}

/// More users of the drop glue. Its address is taken, so that it keeps its argument by pointer.
#[inline(never)]
pub fn users(liner: &mut Liner, path: &str) {
    black_box(std::ptr::drop_in_place::<io::Error> as unsafe fn(*mut io::Error));
    *liner = Liner::new(path.to_string());
    liner.flush();
}
