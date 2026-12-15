use std::net::UdpSocket;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NTP_EPOCH_OFFSET_SECS: u64 = 2_208_988_800;
const CLOCK_TAMPER_DRIFT_SECS: i64 = 120;

/// Tracks elapsed time using `std::time::Instant` (`QueryPerformanceCounter` on Windows)
/// so changing Windows system time cannot reset or bypass screen-time limits.
#[derive(Debug)]
pub struct MonotonicClock {
    start_instant: Instant,
    last_tick_instant: Instant,
    start_system: SystemTime,
    tamper_detected: bool,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock {
    pub fn new() -> Self {
        let now_instant = Instant::now();
        Self {
            start_instant: now_instant,
            last_tick_instant: now_instant,
            start_system: SystemTime::now(),
            tamper_detected: false,
        }
    }

    /// Returns elapsed whole seconds since the previous tick using the monotonic clock.
    pub fn tick_elapsed_secs(&mut self) -> u64 {
        let now_instant = Instant::now();
        let delta = now_instant.saturating_duration_since(self.last_tick_instant);
        let whole_secs = delta.as_secs();
        if whole_secs > 0 {
            self.last_tick_instant += Duration::from_secs(whole_secs);
        }

        // Cross-check wall-clock delta against monotonic delta for tampering detection.
        let mono_total = now_instant
            .saturating_duration_since(self.start_instant)
            .as_secs() as i64;
        if let Ok(sys_delta) = SystemTime::now().duration_since(self.start_system) {
            let diff = (sys_delta.as_secs() as i64 - mono_total).abs();
            if diff > CLOCK_TAMPER_DRIFT_SECS {
                self.tamper_detected = true;
            }
        } else {
            // SystemTime moved backwards before start_system.
            self.tamper_detected = true;
        }

        whole_secs
    }

    pub fn is_monotonic_ok(&self) -> bool {
        !self.tamper_detected
    }

    pub fn elapsed_since_start(&self) -> Duration {
        Instant::now().saturating_duration_since(self.start_instant)
    }
}

/// Queries an SNTP v4 server (default `pool.ntp.org:123`) and returns `(server_unix_ms - local_unix_ms)`.
pub fn query_sntp_offset(server: &str) -> Result<i64, std::io::Error> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    socket.connect(server)?;

    let mut packet = [0u8; 48];
    // LI = 0 (no warning), VN = 4 (SNTPv4), Mode = 3 (client) -> 0b00_100_011 = 0x23
    packet[0] = 0x23;

    let t1_local = unix_now_ms();
    socket.send(&packet)?;

    let mut resp = [0u8; 48];
    let len = socket.recv(&mut resp)?;
    let t4_local = unix_now_ms();
    if len < 48 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "Short SNTP response",
        ));
    }

    // Transmit Timestamp (seconds at 40..44, fraction at 44..48)
    let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as u64;
    let ntp_frac = u32::from_be_bytes([resp[44], resp[45], resp[46], resp[47]]) as u64;

    if ntp_secs < NTP_EPOCH_OFFSET_SECS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid NTP timestamp",
        ));
    }

    let unix_secs = ntp_secs - NTP_EPOCH_OFFSET_SECS;
    let millis_frac = (ntp_frac * 1000) >> 32;
    let server_ms = (unix_secs * 1000 + millis_frac) as i64;
    let local_mid_ms = (t1_local + t4_local) / 2;

    Ok(server_ms - local_mid_ms)
}

fn unix_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_clock_initializes_cleanly() {
        let mut clock = MonotonicClock::new();
        assert_eq!(clock.tick_elapsed_secs(), 0);
        assert!(clock.is_monotonic_ok());
    }
}
