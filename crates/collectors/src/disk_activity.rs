//! How hard each disk is working: how many reads and writes it does, how long each
//! takes, how busy it is and how many wait. Bytes alone can't show a disk is the
//! bottleneck, as one doing small random reads is flat out long before it moves
//! many bytes.
//!
//! Every system keeps running totals for each disk, which are sent as they are.
//! The server works out operations a second, latency, the share of the time the
//! disk was busy and its queue length from the change between two readings when
//! they're read, as it does every other rate. So nothing is kept here from one
//! reading to the next, and the first reading is sent like any other.
//!
//! Linux keeps every total. macOS keeps no busy or idle time, so busy is left out
//! there. Windows keeps idle time rather than busy time, and stamps each reading
//! with its own clock, so busy is the time that clock moved on less the idle time.
//! FreeBSD isn't read yet.

use std::collections::HashMap;

use sysinfo::Disk;

/// A disk's running totals, since it appeared or its counting started. Only their
/// changes mean anything, so where a system can only give one as some other total
/// less another, as Windows' busy time is, it's sent as that.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Totals {
    pub reads: u64,
    pub writes: u64,
    /// The time each read took, added up.
    pub read_secs: f64,
    pub write_secs: f64,
    /// The time anything was under way, where the system knows.
    pub busy_secs: Option<f64>,
    /// The time each operation spent waiting or under way, added up, which over
    /// the time between two readings is how many were waiting or under way on
    /// average. Where the system has no total of its own for it, it's the read
    /// and write time added up, which is how Windows works out its own average
    /// queue length.
    pub queued_secs: Option<f64>,
}

/// Each disk's running totals, by mount point, where the system keeps them.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn totals(disks: &[&Disk]) -> HashMap<String, Totals> {
    platform::totals(disks)
}

/// Nothing on a system that isn't read yet.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn totals(_disks: &[&Disk]) -> HashMap<String, Totals> {
    HashMap::new()
}

/// One device in `/proc/diskstats`: its major and minor numbers and its name.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Device {
    pub major: u64,
    pub minor: u64,
    pub name: String,
}

/// Reads `/proc/diskstats`. Each line has the device's numbers and name, then reads,
/// reads merged, sectors read and time reading, the same four for writes, then
/// operations under way, time busy and time queued. Times are in milliseconds.
#[cfg(any(target_os = "linux", test))]
pub fn parse_diskstats(text: &str) -> HashMap<Device, Totals> {
    let secs = |ms: u64| ms as f64 / 1000.0;
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let number = |index: usize| fields.get(index)?.parse::<u64>().ok();
            let device = Device {
                major: number(0)?,
                minor: number(1)?,
                name: fields.get(2)?.to_string(),
            };
            let totals = Totals {
                reads: number(3)?,
                read_secs: secs(number(6)?),
                writes: number(7)?,
                write_secs: secs(number(10)?),
                busy_secs: number(12).map(secs),
                queued_secs: number(13).map(secs),
            };
            Some((device, totals))
        })
        .collect()
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::path::Path;

    use sysinfo::Disk;

    use super::{Device, Totals, parse_diskstats};

    /// The name the kernel uses for a disk's device, following links like
    /// `/dev/mapper/vg-root` to `dm-0`.
    fn kernel_name(device: &str) -> Option<String> {
        let path = Path::new(device);
        if !path.starts_with("/dev") {
            return None;
        }
        let real = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        Some(real.file_name()?.to_string_lossy().into_owned())
    }

    /// The device a file system is on, by the numbers its mount point says, which
    /// works even for a name like `/dev/root` that isn't a file. Some file systems,
    /// like btrfs, give numbers of their own, so the name is tried as well.
    fn device_of<'a>(disk: &Disk, stats: &'a HashMap<Device, Totals>) -> Option<&'a Totals> {
        if let Ok(stat) = rustix::fs::stat(disk.mount_point()) {
            let (major, minor) = (
                u64::from(rustix::fs::major(stat.st_dev)),
                u64::from(rustix::fs::minor(stat.st_dev)),
            );
            let by_number = stats
                .iter()
                .find(|(device, _)| device.major == major && device.minor == minor);
            if let Some((_, totals)) = by_number {
                return Some(totals);
            }
        }
        let name = kernel_name(&disk.name().to_string_lossy())?;
        stats
            .iter()
            .find(|(device, _)| device.name == name)
            .map(|(_, totals)| totals)
    }

    pub fn totals(disks: &[&Disk]) -> HashMap<String, Totals> {
        let text = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
        let stats = parse_diskstats(&text);
        disks
            .iter()
            .filter_map(|disk| {
                let totals = *device_of(disk, &stats)?;
                Some((disk.mount_point().to_string_lossy().into_owned(), totals))
            })
            .collect()
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod platform {
    use std::collections::HashMap;
    use std::ffi::CString;

    use objc2_core_foundation::{CFDictionary, CFNumber, CFRetained, CFString, CFType};
    use objc2_io_kit::{
        IOBSDNameMatching, IOObjectConformsTo, IOObjectRelease, IORegistryEntryCreateCFProperty,
        IORegistryEntryGetParentEntry, IOServiceGetMatchingService, kIOMainPortDefault,
        kIOServicePlane,
    };
    use sysinfo::Disk;

    use super::Totals;

    const NS_PER_SEC: f64 = 1_000_000_000.0;

    /// How far up from a volume its disk's driver can be. APFS puts a few layers between.
    const MAX_DEPTH: usize = 32;

    /// A name as IOKit takes one: a fixed array, ending with a zero.
    pub(crate) fn io_name(name: &std::ffi::CStr) -> [std::ffi::c_char; 128] {
        let mut array = [0; 128];
        for (place, byte) in array.iter_mut().zip(name.to_bytes().iter().take(127)) {
            *place = *byte as std::ffi::c_char;
        }
        array
    }

    /// The statistics of the driver under a volume, which IOKit keeps for the whole
    /// physical disk, so every volume on one disk reports the same. The way up passes
    /// APFS's own containers and volumes, which keep statistics of a different kind
    /// under the same name, so it stops only at the driver.
    fn statistics(bsd_name: &str) -> Option<Totals> {
        let bsd_name = CString::new(bsd_name).ok()?;
        // SAFETY: the name is a valid C string, and the matching dictionary is
        // handed over to IOServiceGetMatchingService, which releases it.
        let mut entry = unsafe {
            let matching = IOBSDNameMatching(kIOMainPortDefault, 0, bsd_name.as_ptr())?;
            IOServiceGetMatchingService(
                kIOMainPortDefault,
                Some(CFRetained::<CFDictionary>::from(&matching)),
            )
        };
        // IOKit takes names as fixed arrays, and may read all of one.
        let mut plane = io_name(kIOServicePlane);
        let mut driver = io_name(c"IOBlockStorageDriver");
        let (plane, driver) = (&raw mut plane, &raw mut driver);
        let mut found = None;
        for _ in 0..MAX_DEPTH {
            if entry == 0 {
                break;
            }
            // SAFETY: the entry is valid until released, and the names are C strings
            // IOKit only reads.
            if unsafe { IOObjectConformsTo(entry, driver) } {
                let key = CFString::from_static_str("Statistics");
                // SAFETY: as above.
                found = unsafe { IORegistryEntryCreateCFProperty(entry, Some(&key), None, 0) };
                break;
            }
            let mut parent = 0;
            // SAFETY: as above, with somewhere for the parent to go.
            let status = unsafe { IORegistryEntryGetParentEntry(entry, plane, &mut parent) };
            IOObjectRelease(entry);
            entry = if status == 0 { parent } else { 0 };
        }
        if entry != 0 {
            IOObjectRelease(entry);
        }

        let found = found?.downcast::<CFDictionary>().ok()?;
        // SAFETY: IOKit's property dictionaries have strings for keys.
        let found = unsafe { found.cast_unchecked::<CFString, CFType>() };
        let number = |key: &'static str| -> Option<i64> {
            let value = found.get(&CFString::from_static_str(key))?;
            value.downcast::<CFNumber>().ok()?.as_i64()
        };
        let read_secs = number("Total Time (Read)")? as f64 / NS_PER_SEC;
        let write_secs = number("Total Time (Write)")? as f64 / NS_PER_SEC;
        Some(Totals {
            reads: u64::try_from(number("Operations (Read)")?).ok()?,
            writes: u64::try_from(number("Operations (Write)")?).ok()?,
            read_secs,
            write_secs,
            // Its times overlap when a disk does several things at once, so they
            // say nothing of how long it was idle.
            busy_secs: None,
            queued_secs: Some(read_secs + write_secs),
        })
    }

    pub fn totals(disks: &[&Disk]) -> HashMap<String, Totals> {
        disks
            .iter()
            .filter_map(|disk| {
                let device = crate::file_systems::mounted_from(disk.mount_point())?;
                let totals = statistics(device.strip_prefix("/dev/")?)?;
                Some((disk.mount_point().to_string_lossy().into_owned(), totals))
            })
            .collect()
    }
}

#[cfg(windows)]
mod platform {
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;

    use sysinfo::Disk;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeNameForVolumeMountPointW,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_PERFORMANCE, IOCTL_DISK_PERFORMANCE};

    use super::Totals;
    use crate::windows_text::{from_wide, wide};

    /// Windows counts time in hundreds of nanoseconds.
    const TICKS_PER_SEC: f64 = 10_000_000.0;

    /// The longest name a volume has: `\\?\Volume{GUID}\` and a zero.
    const VOLUME_NAME_CHARS: usize = 50;

    /// The device of the volume mounted at a mount point, such as
    /// `\\?\Volume{GUID}` for `C:\`, which works for a volume mounted in a folder
    /// as well as one with a drive letter.
    fn volume_of(mount_point: &str) -> Option<String> {
        let mount_point = wide(mount_point);
        let mut name = [0u16; VOLUME_NAME_CHARS];
        // SAFETY: the mount point ends with a zero, and Windows writes no more of
        // the name than the room it's told of.
        let found = unsafe {
            GetVolumeNameForVolumeMountPointW(
                mount_point.as_ptr(),
                name.as_mut_ptr(),
                VOLUME_NAME_CHARS as u32,
            )
        };
        if found == 0 {
            return None;
        }
        // SAFETY: Windows ended the name with a zero.
        let name = unsafe { from_wide(name.as_ptr()) };
        // The device is the name without its last backslash, which would open the
        // volume's root folder instead.
        Some(name.trim_end_matches('\\').to_string())
    }

    /// The totals Windows keeps for a volume, which its own performance counters
    /// work their rates out from. Asking needs no access to what's on it.
    fn performance(volume: &str) -> Option<DISK_PERFORMANCE> {
        let device = OpenOptions::new()
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(volume)
            .ok()?;
        let mut performance = DISK_PERFORMANCE::default();
        let mut returned = 0;
        // SAFETY: the handle is open until the device is dropped, and Windows
        // writes no more than the size it's told of into the totals.
        let asked = unsafe {
            DeviceIoControl(
                device.as_raw_handle(),
                IOCTL_DISK_PERFORMANCE,
                std::ptr::null(),
                0,
                (&raw mut performance).cast(),
                size_of::<DISK_PERFORMANCE>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        (asked != 0).then_some(performance)
    }

    /// A volume's totals as Windows keeps them. It has no busy time, only idle
    /// time and the time on its own clock when it was asked, so busy is the one
    /// less the other, which is right however far apart two readings are. Its own
    /// average queue length is the read and write time over the time between two
    /// readings, so those added up are what's queued.
    pub(super) fn totals_of(performance: &DISK_PERFORMANCE) -> Totals {
        let secs = |ticks: i64| ticks as f64 / TICKS_PER_SEC;
        let (read_secs, write_secs) = (secs(performance.ReadTime), secs(performance.WriteTime));
        Totals {
            reads: u64::from(performance.ReadCount),
            writes: u64::from(performance.WriteCount),
            read_secs,
            write_secs,
            busy_secs: Some(secs(performance.QueryTime) - secs(performance.IdleTime)),
            queued_secs: Some(read_secs + write_secs),
        }
    }

    pub fn totals(disks: &[&Disk]) -> HashMap<String, Totals> {
        disks
            .iter()
            .filter_map(|disk| {
                let mount_point = disk.mount_point().to_string_lossy().into_owned();
                let totals = totals_of(&performance(&volume_of(&mount_point)?)?);
                Some((mount_point, totals))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DISKSTATS: &str = "\
 259       0 nvme0n1 120 5 9600 240 300 10 24000 900 2 1000 1140 0 0 0 0
 259       1 nvme0n1p1 3 0 24 1 0 0 0 0 0 4 1
   7       0 loop0 0 0 0 0 0 0 0 0 0 0 0
 252       0 dm-0 100 0 8000 200 280 0 22400 840 0 950 1040
";

    #[test]
    fn diskstats_give_each_devices_totals_in_seconds() {
        let stats = parse_diskstats(DISKSTATS);
        let named = |name: &str| {
            stats
                .iter()
                .find(|(device, _)| device.name == name)
                .map(|(device, totals)| (device.major, device.minor, *totals))
                .unwrap()
        };
        assert_eq!(
            named("nvme0n1").2,
            Totals {
                reads: 120,
                writes: 300,
                read_secs: 0.24,
                write_secs: 0.9,
                busy_secs: Some(1.0),
                queued_secs: Some(1.14),
            }
        );
        assert_eq!(
            named("dm-0"),
            (
                252,
                0,
                Totals {
                    reads: 100,
                    writes: 280,
                    read_secs: 0.2,
                    write_secs: 0.84,
                    busy_secs: Some(0.95),
                    queued_secs: Some(1.04),
                }
            )
        );
        assert_eq!(stats.len(), 4);
    }

    #[cfg(windows)]
    #[test]
    fn windows_busy_time_is_its_clock_less_its_idle_time() {
        use windows_sys::Win32::System::Ioctl::DISK_PERFORMANCE;

        let performance = DISK_PERFORMANCE {
            ReadTime: 20_000_000,
            WriteTime: 5_000_000,
            IdleTime: 70_000_000,
            ReadCount: 400,
            WriteCount: 50,
            QueryTime: 100_000_000,
            ..DISK_PERFORMANCE::default()
        };
        assert_eq!(
            platform::totals_of(&performance),
            Totals {
                reads: 400,
                writes: 50,
                read_secs: 2.0,
                write_secs: 0.5,
                busy_secs: Some(3.0),
                queued_secs: Some(2.5),
            }
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn this_host_has_totals_for_its_disks_from_the_first_look() {
        let disks = sysinfo::Disks::new_with_refreshed_list().unwrap();
        let disks: Vec<&Disk> = disks
            .iter()
            .filter(|disk| crate::file_systems::is_real(disk))
            .collect();
        let measured = totals(&disks);
        // A virtual host's disks may not say, but the first real disk does.
        if cfg!(not(target_os = "linux")) || std::path::Path::new("/proc/diskstats").exists() {
            assert!(!measured.is_empty(), "{disks:?}");
        }
        for totals in measured.values() {
            assert!(totals.read_secs >= 0.0 && totals.write_secs >= 0.0);
            assert!(totals.queued_secs.is_some());
            assert_eq!(totals.busy_secs.is_some(), cfg!(not(target_os = "macos")));
        }
    }
}
