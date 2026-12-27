//! What every collector here says of its metrics, for a server to read: it shows
//! metrics from agents on other systems, so each table is built everywhere, even
//! where what reads its metrics isn't.
//!
//! A collector's table is in its own module, beside what it reads its metrics
//! from, where that's built everywhere a server is. The tables here are of the
//! collectors that aren't: the GPU's, which is only built for macOS, and those in
//! the agent, which a server doesn't have. Each of those uses its table from here.

use maxnines_protocol::descriptions::{Description, Unit, all_per_item};

use crate::{counters, host, time_sync};

/// A GPU's metrics, which the `gpu` module reads where it's built.
pub const GPU: [Description; 2] = [
    Description::new("gpu.usage", "GPU usage", Unit::Percent)
        .labels(&["gpu"])
        .described("How busy it is"),
    Description::new("gpu.memory", "GPU memory used", Unit::Bytes)
        .labels(&["gpu"])
        .described("The memory it's using"),
];

/// A temperature sensor's metric.
pub const SENSOR: [Description; 1] =
    [Description::new("sensor.temperature", "Temperature", Unit::Celsius).labels(&["sensor"])];

/// A watched process name's metrics.
pub const PROCESS: [Description; 3] = [
    Description::new("process.count", "Running processes", Unit::Number)
        .labels(&["process"])
        .described("How many are running"),
    Description::new("process.cpu", "Process CPU usage", Unit::Percent)
        .labels(&["process"])
        .described("Their CPU use, added together"),
    Description::new("process.memory", "Process memory usage", Unit::Bytes)
        .labels(&["process"])
        .described("Their memory use, added together"),
];

/// A top program's metrics.
pub const TOP: [Description; 3] = [
    Description::new("top.cpu", "Top processes by CPU", Unit::Percent)
        .labels(&["process"])
        .described("The programs using the most CPU"),
    Description::new("top.memory", "Top processes by memory", Unit::Bytes)
        .labels(&["process"])
        .described("The programs using the most memory"),
    Description::new("top.count", "Top processes' count", Unit::Number)
        .labels(&["process"])
        .described("How many processes of the program are running"),
];

/// What the host has limits on, and what it counts as a whole.
pub const SYSTEM: [Description; 13] = [
    Description::new("system.open_files", "Open files", Unit::Number)
        .series(&["Open", "Limit"])
        .labels(&["kind"])
        .described("Files open across the system, and the most it allows. Not on Windows"),
    Description::new(
        "system.open_files_used",
        "Open file limit used",
        Unit::Percent,
    )
    .described("How close that is to the limit. Not on Windows"),
    Description::new("system.processes", "Processes", Unit::Number)
        .series(&["Running", "Limit"])
        .labels(&["kind"])
        .described("Every process, without threads, and the most the system allows"),
    Description::new("system.processes_used", "Process limit used", Unit::Percent)
        .described("How close that is to the limit"),
    Description::new("system.threads", "Threads", Unit::Number)
        .series(&["Running", "Limit"])
        .labels(&["kind"])
        .described(
            "Every thread, and the most allowed. Linux, which limits threads rather than \
             processes",
        ),
    Description::new("system.threads_used", "Thread limit used", Unit::Percent)
        .described("How close that is to the limit. Linux"),
    Description::new("system.conntrack", "Tracked connections", Unit::Number)
        .series(&["Tracked", "Limit"])
        .labels(&["kind"])
        .described("Connections Linux's firewall is tracking, and the size of its table"),
    Description::new(
        "system.conntrack_used",
        "Connection tracking table used",
        Unit::Percent,
    )
    .described("How full that table is"),
    Description::new("system.sessions", "Login sessions", Unit::Number),
    Description::new("system.tcp", "TCP connections", Unit::Number)
        .series(&["Established", "Listening", "Time wait", "Close wait"])
        .labels(&["state"])
        .described("TCP connections by state"),
    Description::new("system.tcp_total", "All TCP connections", Unit::Number)
        .not_charted()
        .described("Every TCP connection, whatever its state"),
    Description::new("system.failed_services", "Failed services", Unit::Number)
        .described("Services that stopped with an error. Linux and Windows"),
    Description::new(
        "system.failed_service_names",
        "Names of failed services",
        Unit::Text,
    )
    .described("Which services stopped with an error. Linux and Windows"),
];

/// The agent's own use of the host.
pub const AGENT: [Description; 3] = [
    Description::new("agent.memory", "Agent memory", Unit::Bytes)
        .described("The agent's own memory"),
    Description::new("agent.cpu", "Agent CPU", Unit::Percent).described("The agent's own CPU use"),
    Description::new("agent.uptime", "Agent uptime", Unit::Seconds)
        .not_charted()
        .described("How long since the agent started"),
];

/// A drive's metrics, each with a series for every drive.
pub const SMART: [Description; 20] = [
    Description::new("smart.healthy", "Drive healthy", Unit::YesOrNo)
        .labels(&["drive"])
        .described(
            "Whether the drive passes its own SMART assessment. On Windows, a drive Windows \
             calls Warning or Unhealthy doesn't",
        ),
    Description::new("smart.temperature", "Drive temperature", Unit::Celsius).labels(&["drive"]),
    Description::new("smart.power_on", "Drive power-on time", Unit::Seconds)
        .labels(&["drive"])
        .described("How long it has been powered on, in all"),
    Description::new("smart.power_cycles", "Drive power cycles", Unit::Number)
        .labels(&["drive"])
        .described("How many times it has been powered on"),
    Description::new(
        "smart.reallocated",
        "Drive reallocated sectors",
        Unit::Number,
    )
    .labels(&["drive"])
    .described("Sectors it has moved elsewhere after failing to write them (attribute 5)"),
    Description::new(
        "smart.pending",
        "Drive sectors waiting to be reallocated",
        Unit::Number,
    )
    .labels(&["drive"])
    .described("Sectors it couldn't read, waiting to be moved (attribute 197)"),
    Description::new(
        "smart.uncorrectable",
        "Drive uncorrectable sectors",
        Unit::Number,
    )
    .labels(&["drive"])
    .described("Sectors it found it couldn't read in its own offline scan (attribute 198)"),
    Description::new("smart.crc_errors", "Drive cable errors", Unit::Number)
        .labels(&["drive"])
        .described("Errors between the drive and its controller, usually a cable (attribute 199)"),
    Description::new("smart.used", "Drive life used", Unit::Percent)
        .labels(&["drive"])
        .described("How much of its rated life it has used. It can pass 100"),
    Description::new("smart.spare", "Drive spare left", Unit::Percent)
        .labels(&["drive"])
        .described("Spare blocks it has left"),
    Description::new(
        "smart.spare_threshold",
        "Drive spare threshold",
        Unit::Percent,
    )
    .not_charted()
    .labels(&["drive"])
    .described("The spare below which the drive says it's in trouble"),
    Description::new("smart.media_errors", "Drive media errors", Unit::Number)
        .labels(&["drive"])
        .described("Errors it couldn't correct"),
    Description::new(
        "smart.unsafe_shutdowns",
        "Drive unsafe shutdowns",
        Unit::Number,
    )
    .labels(&["drive"])
    .described("Times it lost power without being told first"),
    Description::new(
        "smart.critical_warning",
        "Drive critical warning",
        Unit::Number,
    )
    .not_charted()
    .labels(&["drive"])
    .described("The drive's critical warning, 0 when there's none"),
    Description::new("smart.device", "Drive device", Unit::Text)
        .labels(&["drive"])
        .described("The device it's read as, which can change when the host restarts"),
    Description::new("smart.model", "Drive model", Unit::Text).labels(&["drive"]),
    Description::new("smart.serial", "Drive serial number", Unit::Text).labels(&["drive"]),
    Description::new("smart.protocol", "Drive protocol", Unit::Text)
        .labels(&["drive"])
        .described("How it's attached, such as SATA or NVMe"),
    Description::new("smart.asleep", "Drive asleep", Unit::YesOrNo)
        .labels(&["drive"])
        .described("Whether it was spun down, and so left unread rather than woken"),
    Description::new("smart.note", "Drive note", Unit::Text)
        .labels(&["drive"])
        .described(
            "What the agent noticed about it, such as why smartctl couldn't read it: a USB \
             bridge it doesn't know, say",
        ),
];

/// An array's metrics, then what only a ZFS pool has, each with a series for every
/// array or pool.
pub const RAID: [Description; 23] = [
    Description::new("raid.degraded", "RAID degraded", Unit::YesOrNo)
        .labels(&["array"])
        .described("Whether it's running without all its redundancy"),
    Description::new("raid.failed", "RAID failed", Unit::YesOrNo)
        .labels(&["array"])
        .described("Whether it can't serve what's on it"),
    Description::new("raid.rebuilding", "RAID rebuilding", Unit::YesOrNo)
        .labels(&["array"])
        .described(
            "Whether it's rebuilding its redundancy: an md resync, recovery or reshape, a ZFS \
             resilver, a Storage Spaces repair or an AppleRAID rebuild",
        ),
    Description::new(
        "raid.rebuild_progress",
        "RAID rebuild progress",
        Unit::Percent,
    )
    .labels(&["array"])
    .described("How far the rebuild has got, where its system says"),
    Description::new("raid.scrub_progress", "RAID scrub progress", Unit::Percent)
        .labels(&["array"])
        .described("How far an md check or repair, or a ZFS scrub, has got"),
    Description::new(
        "raid.speed",
        "RAID rebuild or scrub speed",
        Unit::BytesPerSecond,
    )
    .labels(&["array"])
    .described("How fast the rebuild or scrub goes, on Linux md and ZFS"),
    Description::new("raid.devices", "RAID devices", Unit::Number)
        .not_charted()
        .labels(&["array"])
        .described("The devices it's made of, leaving out spares and caches"),
    Description::new("raid.working_devices", "RAID devices working", Unit::Number)
        .labels(&["array"])
        .described("How many of them are working"),
    Description::new("raid.kind", "RAID kind", Unit::Text)
        .labels(&["array"])
        .described("What keeps it, such as md or zfs"),
    Description::new("raid.level", "RAID level", Unit::Text).labels(&["array"]),
    Description::new("raid.state", "RAID state", Unit::Text)
        .labels(&["array"])
        .described("Its system's own word for how it is"),
    Description::new("raid.not_working", "RAID devices not working", Unit::Text)
        .labels(&["array"])
        .described("The devices that aren't working, each with what's wrong with it"),
    Description::new("raid.note", "RAID note", Unit::Text)
        .labels(&["array"])
        .described("What else its system says of it"),
    Description::new("zfs.size", "ZFS pool size", Unit::Bytes)
        .not_charted()
        .labels(&["pool"]),
    Description::new("zfs.used", "ZFS pool space used", Unit::Percent)
        .labels(&["pool"])
        .described("How much of it is used"),
    Description::new("zfs.fragmentation", "ZFS pool fragmentation", Unit::Percent)
        .labels(&["pool"])
        .described("How fragmented its free space is"),
    Description::new("zfs.read_errors", "ZFS read errors", Unit::Number)
        .labels(&["pool"])
        .described("Read errors on its devices since it was imported or `zpool clear` was run"),
    Description::new("zfs.write_errors", "ZFS write errors", Unit::Number)
        .labels(&["pool"])
        .described("Write errors on its devices, counted the same way"),
    Description::new("zfs.checksum_errors", "ZFS checksum errors", Unit::Number)
        .labels(&["pool"])
        .described(
            "Data its devices returned that didn't match its checksum, counted the same way",
        ),
    Description::new("zfs.data_errors", "ZFS data errors", Unit::Number)
        .labels(&["pool"])
        .described("Files or metadata with errors ZFS couldn't repair"),
    Description::new("zfs.scrub_age", "ZFS time since last scrub", Unit::Seconds)
        .labels(&["pool"])
        .described("How long since its last scrub finished, while the last scan was a scrub"),
    Description::new(
        "zfs.scrub_repaired",
        "ZFS repaired by last scrub",
        Unit::Bytes,
    )
    .not_charted()
    .labels(&["pool"])
    .described("What its last scrub repaired"),
    Description::new(
        "zfs.scrub_errors",
        "ZFS errors last scrub couldn't repair",
        Unit::Number,
    )
    .not_charted()
    .labels(&["pool"])
    .described("Errors its last scrub found and couldn't repair"),
];

/// What a host's package manager says of its updates.
pub const UPDATES: [Description; 7] = [
    Description::new("updates.pending", "Updates waiting", Unit::Number)
        .described("Updates waiting to be installed"),
    Description::new("updates.security", "Security updates waiting", Unit::Number)
        .described("How many of them fix security problems, where the system says"),
    Description::new(
        "updates.vulnerable",
        "Packages with known vulnerabilities",
        Unit::Number,
    )
    .described("Installed packages with known vulnerabilities, from `pkg audit`"),
    Description::new("updates.reboot_required", "Reboot required", Unit::YesOrNo)
        .described("Whether it needs a reboot to finish an update"),
    Description::new("updates.lists_age", "Package lists age", Unit::Seconds)
        .described("How long ago its package lists were refreshed"),
    Description::new("updates.manager", "Package manager", Unit::Text).described("What was asked"),
    Description::new("updates.note", "Updates note", Unit::Text)
        .described("What went wrong with part of asking"),
];

/// A watched service's metrics.
pub const SERVICE: [Description; 2] = all_per_item([
    Description::new("service.running", "Services running", Unit::YesOrNo)
        .charted()
        .states("Service", "service.state")
        .labels(&["service"])
        .described("Whether it's running"),
    Description::new("service.state", "Service state", Unit::Text)
        .labels(&["service"])
        .described("The service manager's own word for its state"),
]);

/// A container's metrics, each with a series for every container.
pub const CONTAINER: [Description; 15] = [
    Description::new(
        "container.memory_usage",
        "Container memory of its limit",
        Unit::Percent,
    )
    .labels(&["container"])
    .described("Its memory use against its limit, when it has one"),
    Description::new("container.up", "Containers up", Unit::YesOrNo)
        .charted()
        .states("Container", "container.state")
        .labels(&["container"])
        .described("Whether it's up"),
    Description::new("container.cpu", "Container CPU usage", Unit::Percent)
        .labels(&["container"])
        .described("Its CPU use"),
    Description::new("container.memory", "Container memory", Unit::Bytes)
        .labels(&["container"])
        .described("Its memory use"),
    Description::new(
        "container.memory_limit",
        "Container memory limit",
        Unit::Bytes,
    )
    .labels(&["container"])
    .described("The most memory it may use, when it has a limit"),
    Description::new(
        "container.received",
        "Container network received",
        Unit::Bytes,
    )
    .labels(&["container"])
    .total()
    .described("Received over the network, counted since the container started"),
    Description::new("container.sent", "Container network sent", Unit::Bytes)
        .labels(&["container"])
        .total()
        .described("Sent over the network, counted since the container started"),
    Description::new("container.read", "Container disk reads", Unit::Bytes)
        .labels(&["container"])
        .total()
        .described("Read from disk, counted since the container started"),
    Description::new("container.written", "Container disk writes", Unit::Bytes)
        .labels(&["container"])
        .total()
        .described("Written to disk, counted since the container started"),
    Description::new("container.restarts", "Container restarts", Unit::Number)
        .labels(&["container"])
        .described("How many times it has restarted"),
    Description::new("container.processes", "Container processes", Unit::Number)
        .labels(&["container"])
        .described("How many processes are running in it"),
    Description::new("container.image", "Container image", Unit::Text).labels(&["container"]),
    Description::new("container.state", "Container state", Unit::Text)
        .labels(&["container"])
        .described("Docker's own word for its state"),
    Description::new("container.health", "Container health", Unit::Text)
        .labels(&["container"])
        .described("What its health check says, when it has one"),
    Description::new("container.exit_code", "Container exit code", Unit::Number)
        .labels(&["container"])
        .described("How it ended, for one that isn't running"),
];

/// A watched path's metrics.
pub const FILE: [Description; 5] = all_per_item([
    Description::new("file.exists", "File exists", Unit::YesOrNo)
        .charted()
        .labels(&["path"])
        .described("Whether it's there"),
    Description::new("file.size", "File size", Unit::Bytes)
        .labels(&["path"])
        .described("A file's size, or what's directly in a folder added together"),
    Description::new("file.age", "Time since file changed", Unit::Seconds)
        .labels(&["path"])
        .described("How long since it changed"),
    Description::new("file.folder", "Path is a folder", Unit::YesOrNo).labels(&["path"]),
    Description::new("file.entries", "Folder entries", Unit::Number)
        .labels(&["path"])
        .described("How many files and folders are directly in a folder"),
]);

/// A check command's metrics. A value's series is the command, then the value's
/// label in its performance data.
pub const COMMAND: [Description; 5] = all_per_item([
    Description::new("command.status", "Check command status", Unit::Number)
        .labels(&["command"])
        .described("How the plugin exited: 0 OK, 1 warning, 2 critical, 3 unknown"),
    Description::new("command.ok", "Check command passing", Unit::YesOrNo).labels(&["command"]),
    Description::new("command.message", "Check command message", Unit::Text)
        .labels(&["command"])
        .described("The first line the plugin printed"),
    Description::new("command.value", "Check command values", Unit::Number)
        .labels(&["command", "value"])
        .described("Each value of the plugin's performance data, in what its suffix says"),
    Description::new("command.total", "Check command rates", Unit::Number)
        .labels(&["command", "value"])
        .total()
        .described("Each counter of the plugin's performance data, one written with a c"),
]);

/// A custom metric's metrics. A value's series is the custom metric, then the
/// value's name for a command that gives several.
pub const CUSTOM: [Description; 3] = all_per_item([
    Description::new("custom.ok", "Custom metric working", Unit::YesOrNo)
        .labels(&["metric"])
        .described("Whether its command worked"),
    Description::new("custom.value", "Custom metrics", Unit::Number)
        .labels(&["metric", "value"])
        .described("Each value the command printed, in what its suffix says"),
    Description::new("custom.total", "Custom metric rates", Unit::Number)
        .labels(&["metric", "value"])
        .total()
        .described("Each counter the command printed, one written with a c"),
]);

/// An OpenMetrics page's metrics. A line's series is the page, then the line,
/// labels and all.
pub const OPENMETRICS: [Description; 4] = all_per_item([
    Description::new("openmetrics.up", "OpenMetrics page up", Unit::YesOrNo).labels(&["page"]),
    Description::new(
        "openmetrics.dropped",
        "OpenMetrics series over the limit",
        Unit::Number,
    )
    .not_charted()
    .labels(&["page"]),
    Description::new("openmetrics.value", "OpenMetrics values", Unit::Number)
        .labels(&["page", "line"])
        .described("Each of the page's levels"),
    Description::new("openmetrics.total", "OpenMetrics rates", Unit::Number)
        .labels(&["page", "line"])
        .total()
        .described("Each of the page's running totals, as the page gave it"),
]);

/// An Apache status page's metrics.
pub const APACHE: [Description; 10] = all_per_item([
    Description::new("apache.up", "Apache status page up", Unit::YesOrNo)
        .labels(&["page"])
        .described("Whether the status page answered"),
    Description::new(
        "apache.worker_usage",
        "Apache workers in use",
        Unit::Percent,
    )
    .labels(&["page"])
    .described(
        "Workers busy, of every worker it could start. Near 100% means requests are about \
         to queue",
    ),
    Description::new("apache.requests", "Apache requests", Unit::Number)
        .labels(&["page"])
        .total()
        .described("Requests served, counted since Apache started"),
    Description::new("apache.traffic", "Apache traffic", Unit::Bytes)
        .labels(&["page"])
        .total()
        .described("What it sent, counted since Apache started"),
    Description::new("apache.busy_workers", "Apache busy workers", Unit::Number)
        .labels(&["page"])
        .described("Workers handling a request"),
    Description::new("apache.idle_workers", "Apache idle workers", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .described("Workers waiting for one"),
    Description::new("apache.worker_slots", "Apache worker slots", Unit::Number)
        .labels(&["page"])
        .described("Every worker it could start"),
    Description::new("apache.connections", "Apache connections", Unit::Number)
        .labels(&["page"])
        .described("Open connections. The event MPM only"),
    Description::new("apache.cpu_load", "Apache CPU load", Unit::Percent)
        .not_charted()
        .labels(&["page"])
        .described("The CPU Apache's processes are using"),
    Description::new("apache.uptime", "Apache uptime", Unit::Seconds)
        .not_charted()
        .labels(&["page"])
        .described("How long since Apache started"),
]);

/// An nginx status page's metrics.
pub const NGINX: [Description; 8] = all_per_item([
    Description::new("nginx.up", "nginx status page up", Unit::YesOrNo)
        .labels(&["page"])
        .described("Whether the status page answered"),
    Description::new("nginx.connections", "nginx connections", Unit::Number)
        .labels(&["page"])
        .described("Open client connections"),
    Description::new("nginx.requests", "nginx requests", Unit::Number)
        .labels(&["page"])
        .total()
        .described("Requests served, counted since nginx started"),
    Description::new("nginx.accepted", "nginx connections accepted", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .total()
        .described("Connections accepted, counted since nginx started"),
    Description::new("nginx.dropped", "nginx connections dropped", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .total()
        .described("Connections accepted but never handled, counted since nginx started"),
    Description::new("nginx.reading", "nginx connections reading", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .described("Connections whose request it's reading"),
    Description::new("nginx.writing", "nginx connections writing", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .described("Connections it's answering"),
    Description::new("nginx.waiting", "nginx connections waiting", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .described("Idle connections kept open for the client's next request"),
]);

/// A PHP-FPM status page's metrics.
pub const PHP_FPM: [Description; 9] = all_per_item([
    Description::new("php_fpm.up", "PHP-FPM status page up", Unit::YesOrNo)
        .labels(&["page"])
        .described("Whether the status page answered"),
    Description::new("php_fpm.requests", "PHP-FPM requests", Unit::Number)
        .labels(&["page"])
        .total()
        .described("Requests the pool accepted, counted since it started"),
    Description::new(
        "php_fpm.active_processes",
        "PHP-FPM active processes",
        Unit::Number,
    )
    .labels(&["page"])
    .described("Processes handling a request"),
    Description::new(
        "php_fpm.idle_processes",
        "PHP-FPM idle processes",
        Unit::Number,
    )
    .labels(&["page"])
    .described("Processes waiting for one"),
    Description::new("php_fpm.total_processes", "PHP-FPM processes", Unit::Number)
        .not_charted()
        .labels(&["page"])
        .described("Every process in the pool"),
    Description::new(
        "php_fpm.listen_queue",
        "PHP-FPM requests waiting",
        Unit::Number,
    )
    .labels(&["page"])
    .described(
        "Requests waiting for a free process. Anything above 0 for long means the pool is \
         too small",
    ),
    Description::new(
        "php_fpm.max_children_reached",
        "PHP-FPM process limit reached",
        Unit::Number,
    )
    .not_charted()
    .labels(&["page"])
    .total()
    .described(
        "How often the pool hit `pm.max_children` and couldn't start another process, \
         counted since it started",
    ),
    Description::new(
        "php_fpm.slow_requests",
        "PHP-FPM slow requests",
        Unit::Number,
    )
    .not_charted()
    .labels(&["page"])
    .total()
    .described(
        "Requests slower than `request_slowlog_timeout`, when that's set, counted since the \
         pool started",
    ),
    Description::new("php_fpm.uptime", "PHP-FPM uptime", Unit::Seconds)
        .not_charted()
        .labels(&["page"])
        .described("How long since the pool started"),
]);

/// Each collector's table, by the collector's name.
const TABLES: [(&str, &[Description]); 25] = [
    ("host", &host::HOST_DESCRIPTIONS),
    ("cpu", &host::CPU_DESCRIPTIONS),
    ("memory", &host::MEMORY_DESCRIPTIONS),
    ("disk", &host::DISK_DESCRIPTIONS),
    ("network", &host::NETWORK_DESCRIPTIONS),
    ("counters", &counters::COUNTER_DESCRIPTIONS),
    ("time_sync", &time_sync::TIME_SYNC_DESCRIPTIONS),
    ("gpu", &GPU),
    ("sensors", &SENSOR),
    ("processes", &PROCESS),
    ("top_processes", &TOP),
    ("system", &SYSTEM),
    (AGENT_COLLECTOR, &AGENT),
    ("smart", &SMART),
    ("raid", &RAID),
    ("updates", &UPDATES),
    ("services", &SERVICE),
    ("containers", &CONTAINER),
    ("files", &FILE),
    ("commands", &COMMAND),
    ("custom", &CUSTOM),
    ("openmetrics", &OPENMETRICS),
    ("apache", &APACHE),
    ("nginx", &NGINX),
    ("php_fpm", &PHP_FPM),
];

/// The collector that reads the agent's own use of the host, which every agent
/// runs, so no config rule names it as it does the others.
pub const AGENT_COLLECTOR: &str = "agent";

/// Every metric a collector here describes, whatever system reads it. Templates'
/// aren't among them, as each template describes its own.
pub fn all() -> impl Iterator<Item = &'static Description> {
    TABLES.into_iter().flat_map(|(_, table)| table)
}

/// Each collector here, by its name, with the metrics it describes, for a server
/// to group metrics by the collector that reads them.
pub fn by_collector() -> impl Iterator<Item = (&'static str, &'static [Description])> {
    TABLES.into_iter()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entries::testing::well_described;

    #[test]
    fn every_description_is_one_a_server_can_show_and_no_metric_has_two() {
        well_described(all());
    }

    /// A collector that reads each of its items on its own does for every one of
    /// its metrics, and the item is the first part of each one's series, under one
    /// name. Which collectors those are is checked against how the agent runs them,
    /// in the agent.
    #[test]
    fn a_collector_reads_all_its_metrics_an_item_at_a_time_or_none() {
        let mut apart = Vec::new();
        for (name, table) in by_collector() {
            let marked = table.iter().filter(|one| one.per_item).count();
            assert!(marked == 0 || marked == table.len(), "{name}");
            if marked == 0 {
                continue;
            }
            apart.push(name);
            let item = table[0].labels[0];
            for description in table {
                assert_eq!(description.labels[0], item, "{}", description.name);
            }
        }
        assert_eq!(
            apart,
            [
                "services",
                "files",
                "commands",
                "custom",
                "openmetrics",
                "apache",
                "nginx",
                "php_fpm"
            ]
        );
    }

    /// Each table is under the name of a collector a config rule can name, or the
    /// agent's own, and no collector has two. Checks are described with the checks
    /// themselves, where every collector is looked for.
    #[test]
    fn each_table_is_one_collectors_and_every_collector_has_metrics() {
        let mut names: Vec<&str> = by_collector().map(|(name, _)| name).collect();
        for (name, table) in by_collector() {
            let known = maxnines_protocol::COLLECTORS.contains(&name) || name == AGENT_COLLECTOR;
            assert!(known, "{name} isn't a collector");
            assert!(!table.is_empty(), "{name}");
        }
        names.sort_unstable();
        let mut once = names.clone();
        once.dedup();
        assert_eq!(names, once);
        assert_eq!(
            by_collector().map(|(_, table)| table.len()).sum::<usize>(),
            all().count()
        );
    }
}
