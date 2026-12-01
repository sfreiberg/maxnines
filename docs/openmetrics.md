# OpenMetrics

Most software that can be monitored serves its numbers as a page in the Prometheus
text format, now standardised as OpenMetrics, usually at `/metrics`: web frameworks,
databases, proxies, and the many exporters written for everything else. An agent can
read those pages, so anything that already has one can be charted and alerted on with
nothing added to it.

Fill in **OpenMetrics pages** in a config rule, one address to a line, such as
`http://localhost:9100/metrics`, for pages that need no signing in; pages that do
are [defined on the agent](#pages-that-need-signing-in). That turns the `openmetrics` collector on for the
hosts the rule applies to, and each agent reads its pages with every sample. A page
is usually on the agent's own host, but can be anywhere the agent can reach.

## What's reported

Each line of a page is a series, named by its page and the line as the page wrote
it:

```text
localhost:9100, node_load1
localhost:8080, http_requests_total{method="GET",code="200"}
```

A page's name is its address without `http://`, anything after a `?`, or a path
that's only `/metrics`, so `http://localhost:8080/app/metrics` is
`localhost:8080/app`. Two pages in one rule can't have the same name.

| Metric | Unit | Series | What it is |
| --- | --- | --- | --- |
| `openmetrics.value` | Number | Each page and line | Gauges and anything untyped, as the page gave them |
| `openmetrics.total` | Per second | Each page and line | Counters, as how fast they're rising each second |

- **Counters** only ever go up, so their rate is what's shown. Each is sent as the
  total the page gave, from the first read, and how fast it's rising is worked out
  from those totals when it's charted or alerted on. One that goes backwards has
  started again, as after a restart, and counts as no change for that reading.
- **Histograms and summaries** report their `_sum` and `_count` as rates, which
  divide into an average. A histogram's buckets are left out, as each is a series
  of its own and they add up quickly. A summary's quantiles are kept as values.
- A value that isn't a number, or is infinite, is left out.

The charts on a host's page show the busiest few series. An alert rule picks one
out by its name in brackets:
`openmetrics.value['localhost:9100, node_load1'] > 4`.

## Keeping it small

An exporter can list thousands of series, and most are rarely looked at. An agent
keeps at most 2,000 from a rule's pages, shared equally between them, so four pages
get 500 each. Series past that are counted, not kept, and a name longer than 255
characters is counted with them.

To choose what's kept, list metric names under **OpenMetrics metrics**, with `*` and
`?` for anything:

```text
http_*
process_resident_memory_bytes
pg_stat_database_*
```

Names are matched against the metric alone, without its labels. With none listed,
everything is kept up to the limit.

A name with `!` in front is left out instead. On their own, such names take away
from everything, and alongside names to keep they take away from those:

```text
!go_*
!promhttp_*
```

## Alerting

Two more metrics are there to alert on, and aren't charted:

| Metric | Unit | Series | What it is |
| --- | --- | --- | --- |
| `openmetrics.up` | Yes or no | Each page | Whether the page could be read. When it can't, the host's page says why, such as a timeout |
| `openmetrics.dropped` | Number | Each page | How many series a page had that weren't kept |

## Pages that need signing in

A page behind a username and password, as basic authentication, or a token, sent as
a bearer token, is defined in the agent's own config file, `agent.hcl`, on the host
that reads it, with its address and its login together:

```hcl
openmetrics "node" {
  url      = "http://localhost:9100/metrics"
  username = "metrics"
  password = env("METRICS_PASSWORD")
}

openmetrics "app" {
  url   = "https://app.example.com/internal/metrics"
  token = env("APP_METRICS_TOKEN")
}
```

A config rule then picks these by name under **OpenMetrics pages from the agent's
config**, and their series are named by the block's name, such as `node
node_load1`. The agent lists the names it has in its `agent.openmetrics` fact, never
the addresses or logins, so the rule form can offer them. A name an agent doesn't
have reports that it's missing.

`env()` reads the password or token from the agent's environment, so it needn't be
written in the file. Restart the agent after changing it.

The server never has the password or token, and can't choose where one is sent: it
only ever goes to the address in the same block. Addresses with a username or
password in them aren't accepted in a rule's pages either.

A password or token sent to an `http://` page crosses the network in the clear.
That's fine for a page on the host itself, and worth `https://` for one that isn't.
