# Load testing

`maxnines-loadtest` simulates a fleet of agents against a server and reports how it
held up, so you can size a server before depending on it. The agents are simulated
closely: the same handshake, timers, retries and samples as real ones.

Run it against a test server, because simulated agents are approved and saved like
real ones. If `--url`, or `--admin-url` where rules are changed and agents approved,
isn't on the host running the test, it stops unless given `--yes`. For a server whose
certificate comes from a CA of your own, give that CA's PEM file as `--ca-file`, as
agents are given it as `ca_file`, and only that CA is trusted.

```sh
export MAXNINES_API_KEY=$(maxnines-server api-keys create "Load test" --user you@example.com --expires-in 1d)
maxnines-loadtest --url ws://localhost:9000/ws --agents 5000 --duration 15m
```

It prints a summary, writes `loadtest-report.html`, and exits with 1 if a check
failed. `--strict` fails on warnings as well, and `--json` also writes the results as
JSON. Run `maxnines-loadtest --help` for everything that can be adjusted, including:

| Option | What it does |
| --- | --- |
| `--agents`, `--duration`, `--interval` | How many agents, for how long, and how often each sends what it's read, every 5 seconds unless you say |
| `--ramp` | How long to spread agents connecting over, with `0s` for all at once |
| `--disks`, `--interfaces`, `--cores` | How many readings each has of its disks, network interfaces and CPU cores |
| `--churn` | Percent of agents reconnecting each minute |
| `--backlog` | Saved samples each agent starts with, as if after an outage |
| `--outage-at`, `--outage-for` | Drop every connection during the test |
| `--rule-change-at` | Send every agent a new config during the test, by adding a config rule of its own that it deletes at the end |
| `--fact-changes`, `--facts-every` | How much facts change, and how often they're sent |
| `--hot-agents` | Percent of agents at 99% CPU, to set off alert rules you've made |
| `--viewers`, `--page-every` | People loading pages during the test |

Each simulated agent reads what a real Linux agent reads, as its config says: at
first what the built-in Host rule turns on, every 15 seconds, then whatever config
the server sends it, as a real agent does. It sends what it's read since its last
sample, each reading dated when it was read. A sample with nothing in it isn't sent,
as a real agent doesn't send one, so a short `--interval` can send fewer samples
than it asks for. It answers the server's clock checks, and says it has no action of
any name it's asked to run.

| Collector | Read every | What it reads |
| --- | --- | --- |
| Agent | The config's interval | The agent's own memory, CPU and uptime, which every agent reads |
| Host | The config's interval | Uptime, and when the host started |
| CPU | The config's interval | Usage overall and by core, load average, CPU time, context switches and interrupts |
| Memory | The config's interval | Memory and swap in use, and what the memory went on |
| Disk | The config's interval | Space, inodes, activity, device and file system of each disk |
| Network | The config's interval | Traffic, packets, errors and drops of each interface, and whether its link is up |
| System | The config's interval | Open files, processes, threads, tracked connections, sessions, TCP connections and failed services |
| Time sync | The config's interval | Whether the clock is in sync, and its largest possible error |
| SMART | 15 minutes | The health of a drive for each disk |
| RAID | 1 minute | That there are no arrays |
| Updates | 1 hour | Updates waiting, and whether a reboot is needed |

Collectors a config turns on that aren't in this table are left unread, and each
agent tells the server it skipped them. As a real agent does, each reads what's slow
to change soon after it starts, and a sample saved from before holds what was read
when it was taken, under the config of that time.

Each simulated agent takes a connection on the host running the test, so run it
from a separate host to keep it from competing with the server. One address can
only make about 28,000 connections to a server.
