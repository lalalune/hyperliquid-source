//! Static projection of the initialized scalar fields copied at 0x5a10ce6.
//! Name ownership stays with Started. Leave its native descriptor, padding
//! and inactive storage in the caller's buffer alone.
use node115_twap_advance::{
    Tracker,
    detail::{
        Request, Started,
        wide::{Error, Spot},
    },
};

/// Write the event only after the logical start succeeds. The output is a
/// partial memory image for comparison, never a serializable native object.
pub fn start_into(
    spot: &Spot<'_>,
    tracker: &mut Tracker,
    events: &mut Vec<Started>,
    request: Request,
    out: &mut [u8; 712],
) -> Result<(), Error> {
    let index = events.len();
    spot.start_with_event(tracker, events, request)?;
    let event = &events[index];
    let d = &event.detail;

    // At 0x51829a2 only the tag is cleared. XMM0 still holds the
    // rounded milliseconds, even when the minute conversion clamps.
    let payload = d
        .price
        .unwrap_or_else(|| (request.duration * 1000.).round());
    out[..8].copy_from_slice(&event.tag.to_le_bytes());
    out[8..16].copy_from_slice(&u64::from(d.price.is_some()).to_le_bytes());
    out[16..24].copy_from_slice(&payload.to_le_bytes());
    out[56] = d.marker;
    out[64..72].copy_from_slice(&d.total.to_le_bytes());
    out[72..80].copy_from_slice(&d.filled.to_le_bytes());
    out[80..88].copy_from_slice(&d.value.to_le_bytes());
    out[88..96].copy_from_slice(&d.minutes.to_le_bytes());
    out[96..104].copy_from_slice(&d.millis.to_le_bytes());
    out[104..124].copy_from_slice(&d.user);
    out[124..127].copy_from_slice(&d.flags);
    out[128..136].copy_from_slice(&event.status.to_le_bytes());
    out[152..160].copy_from_slice(&event.id.to_le_bytes());
    for (dst, word) in out[160..172].chunks_exact_mut(4).zip(event.time) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out[172..192].copy_from_slice(&event.user);
    Ok(())
}
