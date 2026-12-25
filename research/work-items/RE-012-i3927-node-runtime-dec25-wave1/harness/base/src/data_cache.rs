use crate::{Error, bulk};
use std::{fmt::Display, hint::black_box, panic::Location};

/// Stand-in for 0x59429e0.
pub fn path<K: Display>(key: &K) -> String {
    let own: fn(&K) -> String = path::<K>;
    bulk!((&raw const *key).cast(), own as *const u8);
    bulk!(own as *const u8, (&raw const *key).cast());
    format!("{key}.json")
}

/// Stand-in for 0x50db530.
#[track_caller]
pub fn read_from_file<T>(path: &str) -> Result<T, Error> {
    let own: fn(&str) -> Result<T, Error> = read_from_file::<T>;
    bulk!(path.as_ptr(), own as *const u8);
    black_box(Location::caller());
    black_box(None).unwrap()
}

#[track_caller]
pub fn write_to_file<T>(value: &T, path: &str) -> Result<(), Error> {
    let own: fn(&T, &str) -> Result<(), Error> = write_to_file::<T>;
    bulk!(path.as_ptr(), own as *const u8);
    black_box((value, path, Location::caller()));
    black_box(None).unwrap()
}

#[inline]
pub fn read<K: Display, T>(key: &K) -> Result<T, Error> {
    read_from_file(&path(key))
}

/// Stand-in for 0x5942c00.
#[track_caller]
pub fn write<K: Display, T>(key: &K, value: &T) {
    write_to_file(value, &path(key)).unwrap()
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
