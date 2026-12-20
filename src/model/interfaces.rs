//! What goes through the PC's own network cards: the figure the box and the ISP see.

/// Bytes received and sent since boot, summed over the interfaces `physical` keeps.
pub fn totals(proc_net_dev: &str, physical: impl Fn(&str) -> bool) -> (u64, u64) {
    let mut sum = (0, 0);
    for line in proc_net_dev.lines() {
        let Some((name, counters)) = line.split_once(':') else { continue };
        if !physical(name.trim()) {
            continue;
        }
        let fields: Vec<u64> = counters.split_whitespace().map_while(|f| f.parse().ok()).collect();
        if let (Some(rx), Some(tx)) = (fields.first(), fields.get(8)) {
            sum.0 += rx;
            sum.1 += tx;
        }
    }
    sum
}

/// A card has a device behind it; bridges, tunnels and loopback do not.
#[cfg(target_os = "linux")]
pub fn read() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    totals(&text, |name| std::path::Path::new("/sys/class/net").join(name).join("device").exists())
}

/// Filled by the Windows probe work; until then the card stays at zero.
#[cfg(windows)]
pub fn read() -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEV: &str = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 501089678  103841    0    0    0     0          0         0 501089678  103841    0    0    0     0       0          0
 wlan0:1000 10 0 0 0 0 0 0 200 2 0 0 0 0 0 0
docker0: 7777 7 0 0 0 0 0 0 8888 8 0 0 0 0 0 0
  eno1: 30 1 0 0 0 0 0 0 4 1 0 0 0 0 0 0
";

    #[test]
    fn only_the_cards_are_summed() {
        assert_eq!(totals(DEV, |name| name == "wlan0" || name == "eno1"), (1030, 204));
    }

    #[test]
    fn a_damaged_line_is_skipped() {
        assert_eq!(totals("wlan0: 12 x\n eno1: 5 0 0 0 0 0 0 0 6", |_| true), (5, 6));
    }
}
