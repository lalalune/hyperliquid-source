use std::any::Any;

pub trait Fork: Any + ErasedClone {
    fn name(&self) -> &'static str;
    fn boxed(&'static self) -> Box<dyn Fork>;
}

pub trait ErasedClone {
    fn clone_ptr(&self) -> *mut ();
}
impl<T: Copy> ErasedClone for T {
    fn clone_ptr(&self) -> *mut () {
        Box::into_raw(Box::new(*self)).cast()
    }
}

macro_rules! forks {
    ($($fork:ident),*) => {
        #[derive(Copy, Clone)]
        pub enum Ethereum { $($fork),* }

        impl Fork for Ethereum {
            fn name(&self) -> &'static str {
                match self { $(Ethereum::$fork => stringify!($fork)),* }
            }
            fn boxed(&'static self) -> Box<dyn Fork> { Box::new(self) }
        }
    }
}
forks!(Frontier, Homestead, Dao, Tangerine, SpuriousDragon, Byzantium,
       Constantinople, Petersburg, Istanbul, MuirGlacier, Berlin, London,
       ArrowGlacier, GrayGlacier, Paris, Shanghai, Cancun, Prague, Osaka,
       Bpo1, Bpo2, Bpo3, Bpo4, Bpo5, Amsterdam);

impl Fork for &'static Ethereum {
    fn name(&self) -> &'static str { (**self).name() }
    fn boxed(&'static self) -> Box<dyn Fork> { Box::new(*self) }
}

#[no_mangle]
pub fn borrow(e: &'static Ethereum) -> &'static dyn Fork { e }

fn main() {
    std::hint::black_box(borrow as fn(&'static Ethereum) -> &'static dyn Fork);
}
