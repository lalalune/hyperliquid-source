#![no_std]
// Model registration only. The extern functions have no bodies in this object.
type Entry = unsafe extern "C" fn();

#[used]
#[cfg(not(argv_only))]
#[link_section = ".anchor"]
static BASE: u8 = 0;

extern "C" {
    #[cfg(not(argv_only))]
    fn teardown();
    #[cfg(argv_only)]
    fn argv();
}

#[used]
#[cfg(not(argv_only))]
#[link_section = ".fini_array"]
static FINI: Entry = teardown;

#[cfg(not(argv_only))]
include!(env!("NATIVE_LIST"));

#[used]
#[cfg(argv_only)]
#[cfg_attr(ordinary, link_section = ".init_array")]
#[cfg_attr(not(ordinary), link_section = ".init_array.00099")]
static ARGV: Entry = argv;
