//! Rates and sizes as the person reads them: decimal units, three significant digits.

use super::{Language, Unit};

const BYTES_FR: [&str; 5] = ["o", "ko", "Mo", "Go", "To"];
const BYTES_EN: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
const BITS: [&str; 5] = ["bit", "kbit", "Mbit", "Gbit", "Tbit"];

pub fn rate(bytes_per_s: f64, unit: Unit, language: Language) -> String {
    match unit {
        Unit::Bytes => format!("{}/s", scaled(bytes_per_s, bytes_units(language), language)),
        Unit::Bits => format!("{}/s", scaled(bytes_per_s * 8.0, &BITS, language)),
    }
}

pub fn size(bytes: u64, language: Language) -> String {
    scaled(bytes as f64, bytes_units(language), language)
}

fn bytes_units(language: Language) -> &'static [&'static str; 5] {
    match language {
        Language::French => &BYTES_FR,
        Language::English => &BYTES_EN,
    }
}

fn scaled(value: f64, units: &[&str; 5], language: Language) -> String {
    let mut value = value.max(0.0);
    let mut index = 0;
    while value >= 1000.0 && index < units.len() - 1 {
        value /= 1000.0;
        index += 1;
    }
    let decimals = match value {
        _ if index == 0 => 0,
        v if v >= 99.95 => 0,
        v if v >= 9.995 => 1,
        _ => 2,
    };
    let mut text = format!("{value:.decimals$}");
    // 999.7 kB rounds to « 1000 »: it is 1.00 MB.
    if text.starts_with("1000") && index < units.len() - 1 {
        index += 1;
        text = "1.00".into();
    }
    if language == Language::French {
        text = text.replace('.', ",");
    }
    format!("{text} {}", units[index])
}

#[cfg(test)]
mod tests {
    use super::*;
    use Language::{English, French};
    use Unit::{Bits, Bytes};

    #[test]
    fn rates_in_both_languages() {
        assert_eq!(rate(29_900_000.0, Bytes, French), "29,9 Mo/s");
        assert_eq!(rate(29_900_000.0, Bytes, English), "29.9 MB/s");
        assert_eq!(rate(327_600.0, Bytes, French), "328 ko/s");
        assert_eq!(rate(1_234.0, Bytes, English), "1.23 kB/s");
        assert_eq!(rate(512.4, Bytes, English), "512 B/s");
    }

    #[test]
    fn rates_in_bits() {
        assert_eq!(rate(29_900_000.0, Bits, French), "239 Mbit/s");
        assert_eq!(rate(29_900_000.0, Bits, English), "239 Mbit/s");
        assert_eq!(rate(100.0, Bits, English), "800 bit/s");
    }

    #[test]
    fn zero_and_rounding_up_to_the_next_unit() {
        assert_eq!(rate(0.0, Bytes, French), "0 o/s");
        assert_eq!(rate(0.0, Bytes, English), "0 B/s");
        assert_eq!(rate(999_700.0, Bytes, English), "1.00 MB/s");
        assert_eq!(rate(-5.0, Bytes, English), "0 B/s");
    }

    #[test]
    fn sizes() {
        assert_eq!(size(1_234_567_890, French), "1,23 Go");
        assert_eq!(size(2_300_000_000, English), "2.30 GB");
        assert_eq!(size(640_000_000, French), "640 Mo");
        assert_eq!(size(0, English), "0 B");
    }
}
