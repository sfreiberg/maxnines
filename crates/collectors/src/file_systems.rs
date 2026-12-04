//! Which mounted file systems hold data of their own on a host's storage.
//!
//! Disk images, loop devices, container layers and the like are mounted like disks,
//! but they're files on another disk, memory, or another file system seen again. A
//! mounted installer would read as a full disk, and a container's layers would
//! repeat the disk under them, so they aren't reported at all.
//!
//! APFS volumes share the space of the container they're in, so on a Mac `/` and
//! `/System/Volumes/Data` are always exactly as full as each other. Only one volume
//! per container is reported, so one disk doesn't alert twice.
//!
//! sysinfo already leaves out network shares and memory file systems such as tmpfs,
//! and on macOS anything the Finder hides, such as the system's own volumes.

use std::collections::HashSet;
use std::path::Path;

use sysinfo::Disk;

/// Whether this is a file system of its own on real storage.
pub fn is_real(disk: &Disk) -> bool {
    // Pseudo file systems hold nothing and report no size.
    disk.total_space() > 0 && !is_stand_in(disk)
}

/// Keeps the first of the file systems that share their space, by mount point,
/// which puts `/` before the rest. Each is also sorted by mount point.
pub fn one_per_space<T>(
    mut disks: Vec<T>,
    mount_point: impl Fn(&T) -> &Path,
    space: impl Fn(&T) -> Option<String>,
) -> Vec<T> {
    disks.sort_by(|a, b| mount_point(a).cmp(mount_point(b)));
    let mut seen = HashSet::new();
    disks.retain(|disk| space(disk).is_none_or(|space| seen.insert(space)));
    disks
}

/// Where a file system's space comes from when it shares it with others: the
/// container, for an APFS volume.
#[cfg(target_os = "macos")]
pub fn shared_space(disk: &Disk) -> Option<String> {
    if disk.file_system() != "apfs" {
        return None;
    }
    let device = mounted_from(disk.mount_point())?;
    apfs_container(&device).map(str::to_owned)
}

#[cfg(not(target_os = "macos"))]
pub fn shared_space(_disk: &Disk) -> Option<String> {
    None
}

/// The container an APFS volume is in, which is the whole disk its name starts
/// with: `/dev/disk3` for `/dev/disk3s5`, or for `/dev/disk3s1s1`, a snapshot of one.
#[cfg(any(target_os = "macos", test))]
fn apfs_container(device: &str) -> Option<&str> {
    let number = device.strip_prefix("/dev/disk")?;
    let digits = number
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(number.len());
    (digits > 0).then(|| &device[..device.len() - number.len() + digits])
}

#[cfg(target_os = "linux")]
fn is_stand_in(disk: &Disk) -> bool {
    linux_stand_in(
        &disk.file_system().to_string_lossy(),
        &disk.name().to_string_lossy(),
        disk.mount_point(),
    )
}

#[cfg(target_os = "freebsd")]
fn is_stand_in(disk: &Disk) -> bool {
    freebsd_stand_in(
        &disk.file_system().to_string_lossy(),
        &mounted_from(disk.mount_point()).unwrap_or_default(),
    )
}

#[cfg(target_os = "macos")]
fn is_stand_in(disk: &Disk) -> bool {
    mounted_from(disk.mount_point())
        .and_then(|device| macos::interconnect(device.strip_prefix("/dev/")?))
        .is_some_and(|interconnect| interconnect == macos::DISK_IMAGE)
}

/// Windows only lists fixed and removable drives, so mounted ISOs are already left
/// out. Attached virtual disks stay, as they're usually somewhere to keep data, like
/// a Dev Drive.
#[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "macos")))]
fn is_stand_in(_disk: &Disk) -> bool {
    false
}

/// Loop devices are files mounted as disks, like snaps. Overlays are container
/// layers over another file system, except a container's own root, which is all an
/// agent running in one can see.
#[cfg(any(target_os = "linux", test))]
fn linux_stand_in(file_system: &str, device: &str, mount_point: &Path) -> bool {
    device.starts_with("/dev/loop") || (file_system == "overlay" && mount_point != Path::new("/"))
}

/// Memory disks are memory or files mounted as disks. Null mounts show another file
/// system again somewhere else, as jails do.
#[cfg(any(target_os = "freebsd", test))]
fn freebsd_stand_in(file_system: &str, device: &str) -> bool {
    device.starts_with("/dev/md") || file_system == "nullfs"
}

/// The device a file system is mounted from, like `/dev/disk3s5`.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub fn mounted_from(mount_point: &Path) -> Option<String> {
    let stats = rustix::fs::statfs(mount_point).ok()?;
    Some(String::from_utf8_lossy(c_name(&stats.f_mntfromname)).into_owned())
}

/// A name `statfs` gives, up to its nul, as the bytes the kernel wrote.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn c_name(name: &[std::ffi::c_char]) -> &[u8] {
    // SAFETY: c_char and u8 have the same size and alignment.
    let bytes = unsafe { std::slice::from_raw_parts(name.as_ptr().cast::<u8>(), name.len()) };
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

/// Whether a file system sysinfo would list as a disk is mounted at exactly this
/// path, so that what the disk says used and free is about this path. Only this
/// path's own file system is asked, never every one that's mounted, as a network
/// share that has stopped answering holds up whatever asks it.
#[cfg(target_os = "macos")]
pub fn is_disk_at(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(stats) = rustix::fs::statfs(path) else {
        return false;
    };
    // sysinfo lists local volumes the Finder shows. A network one is ruled out
    // before the Finder's view is asked, as asking that asks the share.
    c_name(&stats.f_mntonname) == path.as_os_str().as_bytes()
        && stats.f_flags & libc::MNT_LOCAL as u32 != 0
        && macos::is_browsable(path)
}

#[cfg(target_os = "freebsd")]
pub fn is_disk_at(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    let Ok(stats) = rustix::fs::statfs(path) else {
        return false;
    };
    c_name(&stats.f_mntonname) == path.as_os_str().as_bytes()
        && freebsd_counts(c_name(&stats.f_fstypename))
}

#[cfg(target_os = "linux")]
pub fn is_disk_at(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;

    // The kernel's own list, which is read without asking any file system.
    std::fs::read("/proc/self/mounts")
        .is_ok_and(|mounts| linux_disk_at(&mounts, path.as_os_str().as_bytes()))
}

/// Whether the file system in use at `path`, the last of the lines of
/// `/proc/self/mounts` mounted there, is a disk. Its fields are separated by
/// spaces, and a space, tab, newline or backslash in a name is written in octal.
/// Names are bytes, not necessarily UTF-8.
#[cfg(any(target_os = "linux", test))]
fn linux_disk_at(mounts: &[u8], path: &[u8]) -> bool {
    mounts
        .rsplit(|&byte| byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&byte| byte == b' ');
            Some((fields.next()?, fields.next()?, fields.next()?))
        })
        .find(|(_, mount_point, _)| unescaped(mount_point).eq(path.iter().copied()))
        .is_some_and(|(device, _, file_system)| linux_counts(device, path, file_system))
}

/// A name from `/proc/self/mounts`, with its octal escapes turned back into bytes.
#[cfg(any(target_os = "linux", test))]
fn unescaped(name: &[u8]) -> impl Iterator<Item = u8> + '_ {
    let mut rest = name;
    std::iter::from_fn(move || {
        let (&byte, after) = rest.split_first()?;
        let escaped = after.get(..3).filter(|_| byte == b'\\').and_then(|digits| {
            digits.iter().try_fold(0u8, |code, &digit| {
                matches!(digit, b'0'..=b'7')
                    .then(|| code.checked_mul(8)?.checked_add(digit - b'0'))
                    .flatten()
            })
        });
        match escaped {
            Some(code) => {
                rest = &after[3..];
                Some(code)
            }
            None => {
                rest = after;
                Some(byte)
            }
        }
    })
}

/// Whether sysinfo 0.40 lists a Linux file system as a disk: not a pseudo, memory,
/// optical or snap file system, not a network one, and not mounted where the
/// system keeps its own.
#[cfg(any(target_os = "linux", test))]
fn linux_counts(device: &[u8], mount_point: &[u8], file_system: &[u8]) -> bool {
    const NOT_DISKS: &[&[u8]] = &[
        b"rootfs",
        b"sysfs",
        b"proc",
        b"devtmpfs",
        b"cgroup",
        b"cgroup2",
        b"pstore",
        b"squashfs",
        b"rpc_pipefs",
        b"iso9660",
        b"devpts",
        b"hugetlbfs",
        b"mqueue",
        b"tmpfs",
        b"cifs",
        b"nfs",
        b"nfs4",
        b"autofs",
    ];
    !NOT_DISKS.contains(&file_system)
        && !mount_point.starts_with(b"/sys")
        && !mount_point.starts_with(b"/proc")
        && !(mount_point.starts_with(b"/run") && !mount_point.starts_with(b"/run/media"))
        && !device.starts_with(b"sunrpc")
}

/// Whether sysinfo lists a FreeBSD file system as a disk: not a pseudo or memory
/// file system. Network ones are left out too, as sysinfo does everywhere else.
#[cfg(any(target_os = "freebsd", test))]
fn freebsd_counts(file_system: &[u8]) -> bool {
    !matches!(
        file_system,
        b"autofs"
            | b"devfs"
            | b"linprocfs"
            | b"procfs"
            | b"fdescfs"
            | b"tmpfs"
            | b"linsysfs"
            | b"nfs"
            | b"smbfs"
    )
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::CString;

    use objc2_core_foundation::{CFDictionary, CFRetained, CFString, CFType};
    use objc2_io_kit::{
        IOBSDNameMatching, IOObjectRelease, IORegistryEntrySearchCFProperty,
        IOServiceGetMatchingService, kIOMainPortDefault, kIORegistryIterateParents,
        kIORegistryIterateRecursively, kIOServicePlane,
    };

    /// How macOS says a disk is a disk image, which Disk Utility shows as a protocol
    /// of "Disk Image". Mounting a `.dmg` makes one, as does a RAM disk.
    pub const DISK_IMAGE: &str = "Virtual Interface";

    /// Whether the Finder shows this volume, as sysinfo asks. Hidden system volumes,
    /// like `/System/Volumes/VM`, report the whole container's space.
    pub fn is_browsable(mount_point: &std::path::Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        use std::ptr::{self, NonNull};

        use objc2_core_foundation::{CFBoolean, CFIndex, CFURL, kCFURLVolumeIsBrowsableKey};

        let path = mount_point.as_os_str().as_bytes();
        let Ok(length) = CFIndex::try_from(path.len()) else {
            return false;
        };
        // SAFETY: the buffer is the path's bytes, valid for its length.
        let Some(url) =
            (unsafe { CFURL::from_file_system_representation(None, path.as_ptr(), length, true) })
        else {
            return false;
        };
        let mut value: *const CFType = ptr::null();
        // SAFETY: the key is CoreFoundation's own, and on success the value is
        // retained for the caller, who releases it.
        let found = unsafe {
            url.resource_property_for_key(
                kCFURLVolumeIsBrowsableKey,
                (&raw mut value).cast(),
                ptr::null_mut(),
            )
        };
        let Some(value) = NonNull::new(value.cast_mut()).filter(|_| found) else {
            return false;
        };
        // SAFETY: the value was retained for us above.
        let value = unsafe { CFRetained::from_raw(value) };
        value
            .downcast::<CFBoolean>()
            .is_ok_and(|browsable| browsable.as_bool())
    }

    /// How a disk is connected, like `USB`, `PCI-Express` or a disk image. It's on
    /// whichever device under the volume says, so the search goes up from the volume.
    pub fn interconnect(bsd_name: &str) -> Option<String> {
        let bsd_name = CString::new(bsd_name).ok()?;
        // SAFETY: the name is a valid C string, and the matching dictionary is
        // handed over to IOServiceGetMatchingService, which releases it.
        let service = unsafe {
            let matching = IOBSDNameMatching(kIOMainPortDefault, 0, bsd_name.as_ptr())?;
            IOServiceGetMatchingService(
                kIOMainPortDefault,
                Some(CFRetained::<CFDictionary>::from(&matching)),
            )
        };
        if service == 0 {
            return None;
        }
        // SAFETY: the service is valid until released below, and the plane's name
        // is a C string IOKit only reads.
        let protocol = unsafe {
            IORegistryEntrySearchCFProperty(
                service,
                kIOServicePlane.as_ptr().cast_mut().cast(),
                Some(&CFString::from_static_str("Protocol Characteristics")),
                None,
                kIORegistryIterateRecursively | kIORegistryIterateParents,
            )
        };
        IOObjectRelease(service);

        let protocol = protocol?.downcast::<CFDictionary>().ok()?;
        // SAFETY: IOKit's property dictionaries have strings for keys.
        let protocol = unsafe { protocol.cast_unchecked::<CFString, CFType>() };
        let interconnect = protocol.get(&CFString::from_static_str("Physical Interconnect"))?;
        Some(interconnect.downcast::<CFString>().ok()?.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_devices_and_container_layers_are_not_disks_on_linux() {
        assert!(!linux_stand_in("ext4", "/dev/nvme0n1p2", Path::new("/")));
        assert!(!linux_stand_in(
            "xfs",
            "/dev/mapper/vg-data",
            Path::new("/data")
        ));
        assert!(!linux_stand_in("ext4", "/dev/md0", Path::new("/raid")));
        assert!(linux_stand_in(
            "ext4",
            "/dev/loop3",
            Path::new("/mnt/image")
        ));
        let layer = Path::new("/var/lib/docker/overlay2/abc/merged");
        assert!(linux_stand_in("overlay", "overlay", layer));
        assert!(!linux_stand_in("overlay", "overlay", Path::new("/")));
    }

    #[test]
    fn memory_disks_and_null_mounts_are_not_disks_on_freebsd() {
        assert!(!freebsd_stand_in("ufs", "/dev/ada0p2"));
        assert!(!freebsd_stand_in("zfs", "zroot/usr/home"));
        assert!(freebsd_stand_in("ufs", "/dev/md0"));
        assert!(freebsd_stand_in("nullfs", "/usr/home"));
    }

    #[test]
    fn apfs_volumes_belong_to_the_whole_disk_they_are_named_after() {
        assert_eq!(apfs_container("/dev/disk3s5"), Some("/dev/disk3"));
        assert_eq!(apfs_container("/dev/disk3s1s1"), Some("/dev/disk3"));
        assert_eq!(apfs_container("/dev/disk12s2"), Some("/dev/disk12"));
        assert_eq!(apfs_container("/dev/disks"), None);
        assert_eq!(apfs_container("map auto_home"), None);
    }

    #[test]
    fn one_file_system_is_kept_for_each_space_and_root_comes_first() {
        let disks = vec![
            ("/System/Volumes/Data", Some("/dev/disk3")),
            ("/Volumes/Media", Some("/dev/disk5")),
            ("/", Some("/dev/disk3")),
            ("/Volumes/Backup", Some("/dev/disk5")),
            ("/Volumes/USB", None),
            ("/Volumes/Other", None),
        ];
        let kept: Vec<&str> = one_per_space(
            disks,
            |(mount_point, _)| Path::new(mount_point),
            |(_, space)| space.map(str::to_owned),
        )
        .into_iter()
        .map(|(mount_point, _)| mount_point)
        .collect();
        assert_eq!(
            kept,
            ["/", "/Volumes/Backup", "/Volumes/Other", "/Volumes/USB"]
        );
    }

    #[test]
    fn a_linux_disk_is_found_by_its_mount_point_as_the_kernel_writes_it() {
        let mounts = b"/dev/sda1 / ext4 rw 0 0\n\
            /dev/sdb1 /mnt/my\\040disk xfs rw 0 0\n\
            /dev/sdc1 /mnt/caf\xe9 ext4 rw 0 0\n\
            /dev/sdd1 /mnt/back\\134slash ext4 rw 0 0\n";

        assert!(linux_disk_at(mounts, b"/"));
        assert!(linux_disk_at(mounts, b"/mnt/my disk"));
        // A name that isn't UTF-8 is still found, and doesn't hide the others.
        assert!(linux_disk_at(mounts, b"/mnt/caf\xe9"));
        assert!(linux_disk_at(mounts, b"/mnt/back\\slash"));
        assert!(!linux_disk_at(mounts, b"/mnt/my\\040disk"));
        assert!(!linux_disk_at(mounts, b"/mnt"));
        assert!(!linux_disk_at(b"", b"/"));
    }

    #[test]
    fn the_last_file_system_mounted_at_a_point_is_the_one_in_use() {
        let mounts = b"/dev/sda1 /data ext4 rw 0 0\ntmpfs /data tmpfs rw 0 0\n";
        assert!(!linux_disk_at(mounts, b"/data"));

        let mounts = b"tmpfs /data tmpfs rw 0 0\n/dev/sda1 /data ext4 rw 0 0\n";
        assert!(linux_disk_at(mounts, b"/data"));
    }

    #[test]
    fn linux_counts_disks_as_sysinfo_does() {
        assert!(linux_counts(b"/dev/nvme0n1p2", b"/", b"ext4"));
        assert!(linux_counts(b"/dev/sdb1", b"/run/media/sam/USB", b"vfat"));
        assert!(!linux_counts(b"tmpfs", b"/tmp", b"tmpfs"));
        assert!(!linux_counts(b"proc", b"/proc", b"proc"));
        assert!(!linux_counts(b"sysfs", b"/sys", b"sysfs"));
        assert!(!linux_counts(b"/dev/sda1", b"/run/user/1000/doc", b"ext4"));
        assert!(!linux_counts(b"nas:/export", b"/mnt/nas", b"nfs4"));
        assert!(!linux_counts(b"/dev/loop0", b"/snap/core/1", b"squashfs"));
    }

    #[test]
    fn freebsd_counts_disks_as_sysinfo_does_without_network_ones() {
        assert!(freebsd_counts(b"zfs"));
        assert!(freebsd_counts(b"ufs"));
        for left_out in [
            b"devfs".as_slice(),
            b"fdescfs",
            b"procfs",
            b"tmpfs",
            b"nfs",
            b"smbfs",
        ] {
            assert!(!freebsd_counts(left_out), "{}", left_out.escape_ascii());
        }
    }

    #[test]
    fn a_broken_octal_escape_is_kept_as_written() {
        let kept: Vec<u8> = unescaped(b"a\\9zz\\4\\777").collect();
        assert_eq!(kept, b"a\\9zz\\4\\777");
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn a_folder_inside_a_disk_is_not_a_disk() {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        assert!(!is_disk_at(&folder));
        assert!(!is_disk_at(&folder.join("missing")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_start_up_volume_is_a_disk_and_hidden_ones_are_not() {
        assert!(is_disk_at(Path::new("/")));
        // Mounted not to be browsed, but the Finder shows it, as sysinfo lists it.
        assert!(is_disk_at(Path::new("/System/Volumes/Data")));
        // Every Mac since macOS 11 keeps its swap on this hidden volume.
        assert!(!is_disk_at(Path::new("/System/Volumes/VM")));
    }

    #[test]
    fn the_host_has_a_real_file_system() {
        let disks = sysinfo::Disks::new_with_refreshed_list().unwrap();
        assert!(disks.iter().any(is_real), "{disks:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_start_up_disk_is_not_a_disk_image() {
        let device = mounted_from(Path::new("/")).unwrap();
        // A virtual host's disk may not say how it's connected at all.
        let interconnect = macos::interconnect(device.strip_prefix("/dev/").unwrap());
        assert_ne!(interconnect.as_deref(), Some(macos::DISK_IMAGE));
    }
}
