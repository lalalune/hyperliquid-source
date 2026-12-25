// RE-007 #3916. Check the sign before multiplying the signed delta.
{
    let mark = c.mark.get();
    if mark < 0 {
        return None;
    }
    let (value, overflow) = mark.overflowing_mul(delta);
    if overflow {
        return None;
    }
    value
}
