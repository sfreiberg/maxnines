//! What a host's pages and the API say of it beyond its numbers, read by its
//! metrics' names from what it said as entries.

use maxnines_protocol::entries::{EntryValue, Reading};

use super::entries::{entry, lately, number, say, start_storing, text};
use super::*;

fn flag(yes: bool) -> Reading {
    Reading::Value(EntryValue::Bool(yes))
}

fn error(message: &str) -> Reading {
    Reading::Error(message.to_string())
}

impl TestServer {
    /// What the API answers for a host.
    async fn host_api(&self, host: &Identity, what: &str) -> Value {
        let path = format!("/api/v1/hosts/{}/{what}", host.id());
        json_body(&self.http("GET", &path, Some(self.api_key.as_str())).await)
    }

    /// Waits until this many things are kept as going wrong on a host, which is
    /// written after what it said is answered, however long the database takes.
    async fn wait_for_error_count(&self, host: &Identity, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let database = &self.state.database;
            let kept = database.metric_errors(&host.id()).await.unwrap();
            if kept.len() == count {
                return;
            }
            assert!(Instant::now() < deadline, "expected {count}, kept {kept:?}");
            sleep(Duration::from_millis(10)).await;
        }
    }
}

#[tokio::test]
async fn a_hosts_drives_are_read_by_their_metrics_names() {
    let (server, _reader) = start_storing().await;
    let host = identity();
    let mut client = server.connect_approved(&host, "web-1").await;

    // A host that has said nothing of its drives has none.
    say(
        &mut client,
        vec![entry("cpu.usage", &[], lately(5), number("12.5"))],
    )
    .await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": null })
    );

    let (read, asleep, unreadable) = (["Samsung SSD 990 S1"], ["WDC WD40 W2"], ["/dev/sda"]);
    let time = lately(5);
    let denied = "Permission denied";
    say(
        &mut client,
        vec![
            entry("smart.device", &read, time, text("/dev/nvme0")),
            entry("smart.model", &read, time, text("Samsung SSD 990")),
            entry("smart.serial", &read, time, text("S1")),
            entry("smart.healthy", &read, time, flag(true)),
            entry("smart.temperature", &read, time, number("41")),
            entry("smart.asleep", &read, time, flag(false)),
            // One that's asleep says what it's known as, and has nothing for the
            // rest.
            entry("smart.device", &asleep, time, text("/dev/sdb")),
            entry("smart.model", &asleep, time, text("WDC WD40")),
            entry("smart.serial", &asleep, time, text("W2")),
            entry("smart.healthy", &asleep, time, Reading::Nothing),
            entry("smart.temperature", &asleep, time, Reading::Nothing),
            entry("smart.asleep", &asleep, time, flag(true)),
            // One that couldn't be read says where it is, and why.
            entry("smart.device", &unreadable, time, text("/dev/sda")),
            entry("smart.model", &unreadable, time, error(denied)),
            entry("smart.serial", &unreadable, time, error(denied)),
            entry("smart.healthy", &unreadable, time, error(denied)),
            entry("smart.temperature", &unreadable, time, error(denied)),
            entry("smart.asleep", &unreadable, time, flag(false)),
        ],
    )
    .await;
    server.wait_for_error_count(&host, 4).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({
            "drives": [
                { "name": "Samsung SSD 990 S1", "device": "/dev/nvme0", "healthy": true,
                  "temperature_celsius": 41.0, "asleep": false, "note": null },
                { "name": null, "device": "/dev/sda", "healthy": null,
                  "temperature_celsius": null, "asleep": false, "note": denied },
                { "name": "WDC WD40 W2", "device": "/dev/sdb", "healthy": null,
                  "temperature_celsius": null, "asleep": true, "note": null },
            ],
            "problem": null,
        })
    );
    let page = Browser::default()
        .get(&server, &format!("/hosts/{}", host.id()))
        .await;
    assert!(page.body.contains("Samsung SSD 990 S1"));
    assert!(page.body.contains(denied));

    // A drive that fails its own assessment says no, which isn't nothing.
    say(
        &mut client,
        vec![entry("smart.healthy", &read, lately(4), flag(false))],
    )
    .await;
    let drives = server.host_api(&host, "drives").await;
    assert_eq!(drives["drives"][0]["healthy"], false);

    // When no drive can be asked, why is the error of every metric, and what was
    // read before isn't how things are.
    let missing = "smartctl isn't installed";
    let metrics = [
        "smart.device",
        "smart.model",
        "smart.serial",
        "smart.healthy",
        "smart.temperature",
        "smart.asleep",
    ];
    let failed = metrics.map(|metric| entry(metric, &[], lately(3), error(missing)));
    say(&mut client, failed.to_vec()).await;
    server.wait_for_error_count(&host, 6).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": missing })
    );

    // A host with no drives has nothing for each metric, and nothing wrong.
    let none = metrics.map(|metric| entry(metric, &[], lately(2), Reading::Nothing));
    say(&mut client, none.to_vec()).await;
    server.wait_for_error_count(&host, 0).await;
    assert_eq!(
        server.host_api(&host, "drives").await,
        json!({ "drives": [], "problem": null })
    );
}
