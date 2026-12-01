# Checks

A check tries reaching something and says whether it answered, how long it took, and
whatever else it learned on the way. The server runs the ones on the **Checks** page,
each about a [host without an agent](agentless-hosts.md). An
agent runs the ones a [config rule](api-config-rules.md) gives it, from where it is,
which is how to check something that only listens on its own host. Ones that sign in
are defined in the agent's own config, as [below](#on-an-agent).

| Kind | Target | What it checks |
|---|---|---|
| **Website** (`http`) | An address | The page's status, timings, size and certificate, when its domain registration runs out, and optionally that it matches a pattern |
| **Port** (`tcp`) | `host:port` | That it accepts a connection |
| **Certificate** (`tls`) | `host:port` | The certificate, and how many days it has left |
| **DNS** (`dns`) | A host name | That it resolves, optionally from a given server |
| **Ping** (`ping`) | A host name | Round trip and packet loss |
| **PostgreSQL** (`postgres`) | `host:port` | That it answers as PostgreSQL, or that an account can sign in |
| **MySQL or MariaDB** (`mysql`) | `host:port` | That an account can sign in, and its version. It always signs in, as [below](#mysql-and-mariadb) |
| **Redis** (`redis`) | `host:port` | That it answers PING, or that an account can sign in, and its version |
| **Memcached** (`memcached`) | `host:port` | Its version, connections, memory used against its limit, hit rate and evictions |
| **MongoDB** (`mongodb`) | `host:port` | That it answers as MongoDB, or that an account can sign in, and its version |
| **ClickHouse** (`clickhouse`) | `host:port`, its HTTP port | That it answers its ping, or that an account can sign in, and its version |
| **SSH** (`ssh`) | `host:port` | Its host key and the ways it offers to sign in, or that an account can sign in |
| **Mail sending** (`smtp`) | `host:port` | That it greets as a mail server, or that an account can sign in to send |
| **Mailbox** (`imap`, `pop3`) | `host:port` | That it greets as one, or that an account can sign in |
| **FTP or FTPS** (`ftp`) | `host:port` | That it greets as FTP, and its certificate where it offers TLS, or that an account can sign in |
| **Directory** (`ldap`) | `host:port` | That it answers as LDAP, and what it says it is, or that an account can sign in and read the directory |
| **MQTT broker** (`mqtt`) | `host:port` | That it takes a connection, or that an account can, and optionally that a test message comes back |
| **UniFi console** (`unifi`) | The console's address | Every device the console has adopted, each a host of its own, with its CPU, memory, uplink and clients, as [UniFi](unifi.md) describes. Only the server runs these |
| **Heartbeat** (`heartbeat`) | None | That scheduled work, such as a cron job or a backup, pinged its address in time, or [said it failed](#heartbeats) |

An agent older than a kind of check doesn't know it. It runs the rest of its checks,
and reports that one as down, saying the agent needs upgrading.

## A host for each check

Every check the server runs is about a host without an agent, never the server
itself. Choose one on the check's form, or leave it on **New host** and a new host
is made for the check, as **Add a host** on the Hosts page makes one, and recorded
in the audit log the same way. Type the new host's name, or leave it empty and it's
named after what the check reaches, in lower case:

| Kind | Named after | Example target | Host's name |
|---|---|---|---|
| `http`, `unifi` | The host in the address, without the scheme, port, path or any username | `https://www.example.com/health` | `www.example.com` |
| `tcp`, `tls`, `postgres`, `mysql`, `redis`, `memcached`, `mongodb`, `clickhouse`, `ssh`, `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `mqtt` | What's before the port | `db1.internal:5432` | `db1.internal` |
| `dns` | The name it looks up | `example.com` | `example.com` |
| `heartbeat` | The check's own name | | `nightly backup` |
| `ping` | The host it pings | `192.0.2.7` | `192.0.2.7` |

An address stays an address, and an IPv6 one loses its brackets, so
`https://[2001:db8::1]:8443/` gives `2001:db8::1`. The form shows the name the host
would get as you type the target.

Hosts are never matched by name, as two can share one, so two checks added this way
are on two hosts even when they reach the same place. To add a check to a host that's
already there, choose it on the form, or press **Add check** on the host's page.
Deleting a check leaves its host and what the check found, and deleting the host
deletes its checks.

## What's reported

Each of a check's metrics has a series for the check, by its name, so
`check.up['www']` is whether the check called `www` passed. A check reports the ones
its kind reads, and the host's metrics page charts them.

| Metric | Unit | What it is |
|---|---|---|
| `check.up` | Yes or no | Whether it passed |
| `check.error` | Text | Why one that's down is down |
| `check.kind` | Text | What kind of check it is, such as `http` or `ping` |
| `check.status` | Number | A website's HTTP status |
| `check.protocol` | Text | The HTTP version a website answered in |
| `check.size` | Bytes | The size of a website's page |
| `check.compressed` | Yes or no | Whether a website's page came compressed |
| `check.regex_matched` | Yes or no | Whether a website's page matched the check's pattern |
| `check.records` | Number | How many records a DNS lookup returned |
| `check.packet_loss` | % | How many pings got no reply |
| `check.tls_version` | Text | The TLS version agreed |
| `check.tls_offered` | Yes or no | Whether a mail, FTP or LDAP server asked without TLS says it can use it |
| `check.cert_valid` | Yes or no | Whether the certificate is one the checking host trusts, in date and all |
| `check.hostname_valid` | Yes or no | Whether the certificate is for the name checked |
| `check.cert_valid_from` | A time | When the certificate starts |
| `check.cert_valid_until` | A time | When the certificate runs out |
| `check.cert_days` | Number | Days until the certificate runs out |
| `check.domain_days` | Number | Days until a website's domain registration runs out, as in [domain expiry](#domain-expiry) |
| `check.domain_expires_at` | A time | When it runs out |
| `check.server_version` | Text | What the server says it is |
| `check.signed_in` | Yes or no | Whether the check's account could sign in |
| `check.host_key` | Text | An SSH server's host key |
| `check.sign_in_methods` | Text | The ways of signing in an SSH server offers |
| `check.password_sign_in` | Yes or no | Whether an SSH server offers signing in with a password |

Memcached's own numbers are under [Memcached](#memcached).

## What's timed

Each check says how long each stage took, in seconds, so a slow answer can be told
apart from slow DNS. Each stage is timed the same way whatever the kind, and one a
check doesn't go through is left out. On a check's page, the stages are lines on
its **Response time** chart. On its host's metrics page, and in alert rules, each
is a metric of its own.

| Metric | Chart | What it is |
|---|---|---|
| `check.dns` | **DNS lookup time** | Looking up the target's name, or asking the DNS server, for a DNS check |
| `check.connect` | **Connection time** | Opening the TCP connection, once the address is known, and nothing after it: no TLS, greeting or signing in |
| `check.tls` | **TLS handshake time** | The TLS handshake, for a website, a certificate, and mail, FTP, LDAP and the rest over TLS |
| `check.first_byte` | **Time to first byte** | A website, and a UniFi console's first answer: from sending the request to the answer starting |
| `check.download` | **Download time** | A website, and a UniFi console's first answer: reading the rest of it |
| `check.search` | **Directory search time** | LDAP, signed in: reading the entry the directory's data starts at |
| `check.round_trip` | **Test message round trip** | MQTT: a test message going to the broker and coming back |
| `check.response` | **Check response time** | The whole check, when it worked, signing in included |
| `check.rtt_min` | **Fastest ping round trip** | A ping's fastest reply |
| `check.rtt_max` | **Slowest ping round trip** | A ping's slowest reply |
| `check.rtt_stddev` | **Ping round trip deviation** | How much a ping's replies varied |

A database or Redis check opens a connection to time it, then its driver connects
again to do its work, so signing in shows in `check.response` and never in
`check.connect`.

## Ping

A ping check reports a host as up if the host itself replied to any of its pings,
not when a router answers that it can't be reached. Pings that went unanswered
show in its packet loss. On Windows MaxNines sends the pings itself.
On Linux, macOS and FreeBSD it runs the system's own `ping`, which every account can
use there, and pings the name's IPv4 address if it has one.

## Memcached

A Memcached check asks for Memcached's `stats` in its plain-text protocol, and reports:

| Metric | Unit | What it is |
|---|---|---|
| `check.connections` | Number | Connections it has open, the check's own included |
| `check.memory_used` | Bytes | What its keys take |
| `check.memory_limit` | Bytes | What they're allowed (`-m`) |
| `check.memory_usage` | % | What they take of what they're allowed |
| `check.hit_rate` | % | Of the reads since it started, the share it had the key for |
| `check.evictions` | Number | Keys dropped to make room since it started, which grows when it's too small |

Its version is `check.server_version`.

A check keeps nothing between runs, so the hit rate and evictions are since Memcached
last started, not since the last run. A sudden drop in the hit rate shows best on a
Memcached that's been up a while.

It never signs in. A Memcached started with a password file (`-Y`) answers that it
wants a login, which shows it's up, with nothing more to report. One that only signs
in with SASL (`-S`) does so over its binary protocol, which the check doesn't speak,
so it doesn't answer `stats` and counts as down. Tick **Use TLS from the start** for a Memcached started with TLS
(`-Z`), and its certificate is read as a website's is.

## FTP and FTPS

An FTP check reads the server's greeting, then asks to upgrade to TLS with `AUTH TLS`,
which is explicit FTPS. Where the server agrees, the check upgrades and reads its
certificate as a website check does, with its days left on **Certificate days left**,
and a certificate that fails counts as down unless **Don't count a bad certificate as
down** is ticked. `tls_offered` says whether it agreed. For implicit FTPS, usually on
port 990, tick **Use TLS from the start**.

Given a username and password, it signs in after upgrading and then leaves. Like a
mail check, it never sends a password without TLS, so signing in to a server that
doesn't offer it counts as down without the password being sent. To check a plain
FTP server, don't sign in. No data connection is ever opened, so nothing is listed,
fetched or sent.

## LDAP and Active Directory

An LDAP check, for OpenLDAP, 389 Directory Server, Active Directory and other
directories, asks to upgrade to TLS with StartTLS. Where the server agrees, the
check upgrades and reads its certificate as a website check does, and a certificate
that fails counts as down unless **Don't count a bad certificate as down** is ticked.
`tls_offered` says whether it agreed. A server that hangs up rather than answer, as
some proxies do with a request they don't know, is checked again without asking,
and doesn't offer TLS. For LDAPS, usually on port 636, tick **Use TLS from the
start**. Without it, a check of an LDAPS port says it answered in TLS, or closed
the connection without answering, which is how such a port takes what isn't TLS.

It then reads the directory's root entry, which says where its data starts and,
for some servers such as 389 Directory Server, what it is, in `check.server_version`.
OpenLDAP and Active Directory don't say. A server that won't let anyone read its
root entry without signing in still counts as up, as it answered as LDAP.

Given a username and password, it signs in with a simple bind and reads the entry
the directory's data starts at, such as `dc=example,dc=com`, asking for none of its
attributes, which shows the directory's database is working. That's Active
Directory's own domain, or the first of the server's naming contexts the account can
read, as a server can list one of its own first, such as OpenLDAP's `cn=accesslog`.
How long the read that worked takes is `check.search`, the **Directory search
time**. Signed in, a
check that can't read the root entry, or finds no naming contexts in it, counts as
down, saying why. The username is the account's DN, such
as `cn=monitor,ou=services,dc=example,dc=com`, or for Active Directory
`monitor@example.com`. Like a mail check, it never sends a password without TLS, so
signing in to a server that doesn't offer it counts as down without the password
being sent. It never writes anything.

## MQTT

An MQTT check connects to the broker in MQTT 3.1.1, which every broker speaks, with
a clean session, so the broker keeps nothing for it after it leaves. Given a username
and password, or a username alone for a broker that takes that, it signs in, and
counts as down if it isn't let in. Without them, a broker that needs signing in
still counts as up, as it answered as a broker.

MQTT has no way to upgrade to TLS, so for a broker using TLS, usually on port 8883,
tick **Use TLS from the start**, and its certificate is read as a website's is.
Without it, a check of such a port says so, as for LDAPS. A broker takes a password as it is, so as for Redis, a check only sends one without
TLS to a broker on its own host, and a check that would send one elsewhere is turned
down when it's saved.

Given a **Test message topic**, such as `monitoring/maxnines`, the check subscribes
to it, sends a message there that no other would, and waits for it to come back.
How long that takes from sending it is `check.round_trip`, the **Test message round
trip**, which is how long a message takes to pass through the broker. Both go at most once and the
message isn't retained, so nothing is left on the topic. A broker whose rules don't
let the account send to the topic, or read it, usually drops the message without
saying so, which counts as down, saying the message didn't come back in time. Use a
topic set aside for the check, as other messages sent there are passed over.

## Heartbeats

A heartbeat check watches work that runs on a schedule, which no outward check can
see: a cron job, a backup, a batch run. Instead of the server reaching it, the work
calls the heartbeat's own address when it finishes, and the check is down if it
hasn't by the time it should have. Only the server watches heartbeats, so they're
added on the **Checks** page or through the [API](api-remote-checks.md), never in a
config rule.

- **Run every** is how often the work runs, from a minute to 31 days, and **Grace
  time** how much later than that a ping can come, for work that starts late or
  takes a while. A heartbeat pinged every day at 02:00 with an hour's grace is down
  from 03:00 the next day if it hasn't been pinged again. The period is a length of
  time, not a cron schedule, so work that only runs on weekdays needs a grace time
  that covers the weekend.
- A new heartbeat, or one changed or resumed, is given its first period and grace
  from then. So is one that has never been pinged when the server starts; one that
  has keeps counting from its last ping, so a restart never hides a run that's late.
- It's down from the moment its work says it failed, until a run works.

Its address is on the check's page, shown only to editors and admins, and is the
server's own address, on its one port, followed by `/ping/` and a random token:

```text
https://monitor.example.com/ping/0f3c9a6e5b1d4c7a8e2f6b9d1a3c5e7f
```

| Address | What it says |
|---|---|
| `…/ping/<token>` | A run finished and worked |
| `…/ping/<token>/start` | A run started, so the next ping times it, as **Last run took** and on **Check response time** |
| `…/ping/<token>/fail` | A run failed, so the check is down now rather than when the next one is due |

Each takes `GET`, `HEAD` or `POST`, needs no sign in, and answers `200` with `OK`.
What's sent with it is never read. An address that isn't a heartbeat's answers
`404`, and pings to one heartbeat closer together than a second, or many wrong
addresses from one place, are turned away with `429`. Pings to a paused heartbeat
are kept, but say nothing until it's resumed.

Anyone with the address can say the work ran, which could hide a failure, so keep
it as you would a password. **New address** on the check's page, or
[`POST /api/v1/remote-checks/{id}/ping-address`](api-remote-checks.md#give-a-heartbeat-a-new-address),
gives it a new one and stops the old one working at once. Who did that is in the
audit log; the address never is.

### From cron

Ping when the work worked, and say it failed when it didn't:

```sh
0 2 * * * /usr/local/bin/backup.sh && curl -fsS -m 10 --retry 3 https://monitor.example.com/ping/0f3c… > /dev/null || curl -fsS -m 10 --retry 3 https://monitor.example.com/ping/0f3c…/fail > /dev/null
```

To time each run too, ping `/start` first:

```sh
#!/bin/sh
url=https://monitor.example.com/ping/0f3c…
curl -fsS -m 10 --retry 3 "$url/start" > /dev/null
if /usr/local/bin/backup.sh; then
  curl -fsS -m 10 --retry 3 "$url" > /dev/null
else
  curl -fsS -m 10 --retry 3 "$url/fail" > /dev/null
fi
```

### From a Windows scheduled task

Windows 10, 11 and Server 2019 and later come with `curl.exe`. In the task's action,
run a PowerShell script such as:

```powershell
$url = "https://monitor.example.com/ping/0f3c…"
& C:\Scripts\backup.ps1
if ($?) { curl.exe -fsS -m 10 --retry 3 $url } else { curl.exe -fsS -m 10 --retry 3 "$url/fail" }
```

Or ping with PowerShell alone: `Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 $url`.

## Domain expiry

A website check also finds out when the site's domain registration runs out, from the
domain's registry over RDAP, the successor to WHOIS, and reports it as **Domain days
left**. IANA's list says which registry answers for each top-level domain, and the
check asks about the site's host name and then each name above it until the registry
recognises one, so `www.example.co.uk` finds `example.co.uk`.

- Each domain is asked about at most twice a day, and IANA's list once a day, however
  often the check runs, as registries limit how often they're asked.
- It happens after the check's own timing, within the check's time limit, and never
  makes the check fail. If the registry can't be reached, doesn't say, or doesn't
  answer in time, the check's result says why, and a lookup that ran out of time
  carries on so that the next run has its answer.
- A domain's answer serves every name under it, so `www.example.com` and
  `api.example.com` share one lookup. A registry that couldn't be asked is asked
  again after an hour.
- Addresses and names without a public registry, such as `printer.local`, are skipped,
  and so are domains whose registry doesn't offer RDAP, such as `.io`.
- Untick **Look up when the domain expires** on the check to turn it off.

To be warned in good time, add an alert rule on **Domain days left** below 30.

## Signing in

A database, Redis, SSH, mail, FTP, LDAP or MQTT check that isn't given a way to sign in checks only
what it can without one: that the server answers, and as what. Given a username and
password, or for SSH a private key, it signs in, and counts as down if it can't.
Nothing else is done once it has: no queries are run, no commands, and no mail is
sent or read. An LDAP check reads one entry, and an MQTT check sends its test
message, where it's given a topic.

### On the server

Under **Signing in** on the check's form, choose how, then give the username and the
password or key. A password or key is either typed in, and then kept in the server's
database and never shown again, on any page or through the API, or named as an
environment variable of the server's. The variable's name has to start with
`MAXNINES_SECRET_`, as for [metrics pages](agentless-hosts.md#passwords-and-tokens),
and it's read each time the check runs. Leaving it empty when editing keeps the one
saved, unless the target moves to another server, which has to be given it again.

### On an agent

The server never has an agent's passwords, and never chooses where they go. A check
that signs in is a `check` block in the agent's own config file, `agent.hcl`, with
what it reaches and how it signs in:

```hcl
check "bastion" {
  kind             = "ssh"
  target           = "bastion.example.com:22"
  username         = "monitor"
  private_key_file = "/etc/maxnines/bastion_key"
  host_key         = "SHA256:Dfij..."
}

check "mail" {
  kind     = "imap"
  target   = "mail.example.com:993"
  tls      = true
  username = "monitor@example.com"
  password = env("MAIL_PASSWORD")
}

check "broker" {
  kind     = "mqtt"
  target   = "mqtt.example.com:8883"
  tls      = true
  username = "maxnines"
  password = env("MQTT_PASSWORD")
  topic    = "monitoring/maxnines"
}
```

Each can also have `insecure = true`. A database, Redis included, is a [`database` block](database-stats.md#the-database-block)
instead, which reads its stats as well as whether it answers. The agent tells the server the names of the
checks its config allows, never more, and a [config rule](api-config-rules.md) picks
which of them to run and how often, under **Checks from the agent's config**. A name
the agent doesn't have reports that it's missing. Checks with nothing to sign in
with, such as a website's, are given whole in the config rule instead, and a `check`
block of a kind that never signs in is refused.

A key file is read when the agent starts, so it has to be readable by the user the
agent runs as. Restart the agent after changing any of these.

### Certificates

A PostgreSQL check uses TLS whenever the server offers it, and with **Use TLS**
ticked, only over TLS, so one that stops offering it, or someone in the middle
answering for it, is never sent the password. MySQL, MariaDB, Redis and MongoDB
checks use TLS when **Use TLS** is ticked. Redis takes a password as it is, with
nothing to hide it, so a Redis check only sends one without TLS to the host itself,
and one elsewhere needs **Use TLS**. The certificate is checked as a website's
is, during the handshake, so a password is never sent to a server whose certificate
can't be trusted. For a server with a certificate from a private authority, tick
**Don't count a bad certificate as down**.

A mail check uses TLS from the start when **Use TLS from the start** is ticked, as on
ports 465 (SMTP), 993 (IMAP) and 995 (POP3). Otherwise it connects in the clear and,
before signing in, upgrades with STARTTLS (STLS for POP3). A server that won't
upgrade isn't sent the password, and the check counts as down, saying why. Use a
mailbox set aside for the check.

MySQL 8's usual way of signing in, `caching_sha2_password`, needs TLS for an
account's first sign-in after the server restarts. Tick **Use TLS** for MySQL 8.

## SSH

Without signing in, an SSH check reports the server's host key, as its SHA-256
fingerprint, and the ways it offers to sign in, such as `publickey, password`. **SSH
offers password sign-in**, `check.password_sign_in`, is true while a password is
accepted, to alert on for servers that should only take keys. A server offering `keyboard-interactive` counts, as that's
how a password is usually asked for through PAM, as FreeBSD does by default. From
outside, it can't be told from a server that uses it only for a one-time code after a
key, which counts too: there, set `KbdInteractiveAuthentication no` if it isn't needed,
or alert only on servers that never use it that way.

Put the fingerprint the check's page shows under **Expected host key** to have any
other key count as down, as it would after a reinstall, or with someone in the
middle. A check with an expected key never signs in to a server with a different one.

OpenSSH 9.8 and later hold back an address that keeps disconnecting before signing
in, which a check does each time it doesn't sign in. Running every minute or less
often stays well clear of that. To check more often, sign in, or add the checking
host to the server's `PerSourcePenaltyExemptList`.

## Monitoring accounts

Give a check an account of its own, which can do no more than it needs. Signing in
needs almost nothing, and that's all a check does for now. Capping the account's
connections stops a check that's gone wrong from using up the server's.

### PostgreSQL

```sql
CREATE ROLE maxnines WITH LOGIN PASSWORD 'a long random password' CONNECTION LIMIT 3;
ALTER ROLE maxnines SET default_transaction_read_only = on;
ALTER ROLE maxnines SET statement_timeout = '5s';
```

Every role can connect to a database unless that's been taken away, in which case
add `GRANT CONNECT ON DATABASE postgres TO maxnines;`. Allow the checking host in
`pg_hba.conf`, preferably over TLS:

```text
hostssl  postgres  maxnines  192.0.2.10/32  scram-sha-256
```

Connect to the server itself, not through a pooler such as PgBouncer or a load
balancer, which would answer for it.

### MySQL and MariaDB

```sql
CREATE USER 'maxnines'@'192.0.2.10' IDENTIFIED BY 'a long random password'
  WITH MAX_USER_CONNECTIONS 3;
```

A user with no grants can sign in, which is all a check needs. Name the checking
host rather than `'%'`, and for a check on the same host use `127.0.0.1`, as
`localhost` means the Unix socket to MySQL. Keep the limit at 2 or more, as a quick
reconnect at a limit of 1 can be refused.

A MySQL check always signs in, with a username at least, so it can't be in a config
rule, which never has an agent's passwords. On an agent, give it as a [database
block](database-stats.md#the-database-block) in the agent's config, which signs in
and reads its stats too. An account with no password works where MySQL lets one in, such as over
the socket with `auth_socket` or MariaDB's `unix_socket`. A check that only read
MySQL's greeting and hung up would count, as a load balancer's health check does,
toward MySQL blocking the host it's checked from once `max_connect_errors` of them
come in a row with no sign-in between. A `tcp` check of a MySQL port does just that,
so check MySQL with a `mysql` check instead, unless something on the checking host
signs in to it often anyway. Connections over loopback aren't counted.

### Redis

Redis 6 and later have users of their own:

```text
ACL SETUSER maxnines on >a-long-random-password -@all +ping +info
ACL SAVE
```

`+info` lets the check report the server's version, and is all reading its
[stats](collectors-redis.md) needs too. `ACL SAVE` keeps the user over a
restart when users are kept in an ACL file; with users in `redis.conf`, use
`CONFIG REWRITE` instead. Before Redis 6 there's one password for everything, given
without a username, and the check can then do anything a client can.

On Amazon ElastiCache, users are made through its API with the same access string,
and it needs TLS.

### MongoDB

```javascript
use admin
db.createUser({ user: "maxnines", pwd: passwordPrompt(), roles: [] })
```

A user with no roles can sign in and be told the server's version, which is all a
check needs. Make it in `admin`, or give the database it was made in as the check's
**Database**.

A MongoDB check talks to the one server it's given, never the rest of its replica
set or cluster, so give each member its own check. It takes `host:port`, not a
`mongodb+srv://` address; on Atlas, use a member's host name, shown under the
cluster's connection details, and tick **Use TLS**, which Atlas needs.

### LDAP

On OpenLDAP or 389 Directory Server, make an entry for the check with a password,
which can do no more than sign in and read what anyone may:

```text
dn: cn=maxnines,ou=services,dc=example,dc=com
objectClass: organizationalRole
objectClass: simpleSecurityObject
cn: maxnines
userPassword: {SSHA}...
```

Make the hash with `slappasswd`. Whether it can read the entry the data starts at
depends on the server's access rules; most let any account that's signed in read
it, and a check that's refused counts as down, saying the account isn't allowed to
read the directory.

On Active Directory, any domain user can sign in and read the domain's own entry, so
make an ordinary user, outside any admin groups, with a password that doesn't
expire, and sign in with `maxnines@example.com`. Give each domain controller its own
check, by its own name, as the domain's name answers with any of them.

### MQTT

On Mosquitto, add a user with `mosquitto_passwd`, and where an ACL file limits what
each can do, let it use only the check's topic:

```text
user maxnines
topic readwrite monitoring/maxnines
```

Other brokers, such as EMQX and HiveMQ, have the same in their own access rules. A
check that only connects needs nothing but signing in.

### What other tools ask for

Monitoring tools that read a database's health, rather than just signing in, ask for
more: on PostgreSQL 10 and later, membership of `pg_monitor`; on MySQL, `PROCESS`,
`REPLICATION CLIENT` and `SELECT` on `performance_schema`; on Redis, `+info` and a
few others; on MongoDB, the `clusterMonitor` role. MaxNines will ask for the same once its checks read more than whether
they can sign in.
