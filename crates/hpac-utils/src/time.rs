use std::time::{Duration, SystemTime, UNIX_EPOCH};

const WINDOWS_TO_UNIX_100NS: u64 = 116_444_736_000_000_000;

#[must_use]
pub fn duration_as_millis_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[must_use]
pub const fn filetime_to_unix_ms(low: u32, high: u32) -> u64 {
    let ticks = ((high as u64) << 32) | (low as u64);
    ticks.saturating_sub(WINDOWS_TO_UNIX_100NS) / 10_000
}

#[must_use]
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, duration_as_millis_u64)
}

#[must_use]
pub fn is_interval_due(last: Option<u64>, now_ms: u64, interval: Duration) -> bool {
    let interval_ms = duration_as_millis_u64(interval);
    last.is_none_or(|prev| now_ms.saturating_sub(prev) >= interval_ms)
}
