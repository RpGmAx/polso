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

/// Windows: `(InterfaceAndOperStatusFlags, IfType, InOctets, OutOctets)` per interface. A card is
/// hardware; its filter layers are listed again with the same counters, and are not cards.
pub fn windows_totals(rows: &[(u8, u32, u64, u64)]) -> (u64, u64) {
    const HARDWARE: u8 = 1;
    const FILTER: u8 = 2;
    const LOOPBACK: u32 = 24;
    rows.iter()
        .filter(|(flags, kind, ..)| flags & HARDWARE != 0 && flags & FILTER == 0 && *kind != LOOPBACK)
        .fold((0, 0), |(rx, tx), (_, _, i, o)| (rx + i, tx + o))
}

/// A card has a device behind it; bridges, tunnels and loopback do not.
#[cfg(target_os = "linux")]
pub fn read() -> (u64, u64) {
    let text = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    totals(&text, |name| std::path::Path::new("/sys/class/net").join(name).join("device").exists())
}

#[cfg(windows)]
pub fn read() -> (u64, u64) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2};
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: an out-pointer to a table freed below.
    if unsafe { GetIfTable2(&mut table) } != 0 || table.is_null() {
        return (0, 0);
    }
    // SAFETY: `NumEntries` rows follow, until FreeMibTable.
    let rows: Vec<(u8, u32, u64, u64)> = unsafe {
        std::slice::from_raw_parts(std::ptr::addr_of!((*table).Table).cast::<MIB_IF_ROW2>(), (*table).NumEntries as usize)
            .iter()
            .map(|r| (r.InterfaceAndOperStatusFlags._bitfield, r.Type, r.InOctets, r.OutOctets))
            .collect()
    };
    // SAFETY: the table GetIfTable2 gave.
    unsafe { FreeMibTable(table.cast()) };
    windows_totals(&rows)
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
    fn only_hardware_cards_count_on_windows() {
        let rows = [(0b001, 6, 1_000, 200), (0b011, 6, 1_000, 200), (0b001, 24, 5, 5), (0, 6, 77, 77)];
        assert_eq!(windows_totals(&rows), (1_000, 200));
    }

    #[test]
    fn a_damaged_line_is_skipped() {
        assert_eq!(totals("wlan0: 12 x\n eno1: 5 0 0 0 0 0 0 0 6", |_| true), (5, 6));
    }
}
