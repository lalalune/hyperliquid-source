use p19_lib::*;

#[inline(never)]
pub fn run() {
    go!(((), ValueState<Y32, Y20>) ((), ValueState<Y20, Z20>) ((), UniqueKeyState<(), Y32, Y20>) ((), ValueState<Y32, Y12>) (Ha, ValueState<Y32, Y20>));
    gop!(((), ValueState<Y32, Y20>) ((), ValueState<Y20, Z20>) ((), UniqueKeyState<(), Y32, Y20>) ((), ValueState<Y32, Y12>) (Ha, ValueState<Y32, Y20>));
}
