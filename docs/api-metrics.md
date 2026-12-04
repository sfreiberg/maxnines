# Metrics API

## List metrics

`GET /api/v1/metrics`

Every metric there is, for use as `{metric}` in [a host's metrics](api-hosts.md) and in
[alert rules](api-alert-rules.md): the metrics MaxNines has built in, then those of
every [template](templates.md) that's on, by their full names, such as `myapp.lag`.
One of a template's has the template's `key` as `template`, and the `description` the
template gives it. A built-in one has a `template` of `null`, and a `description`
only where the title doesn't say enough.

`unit` is what the metric's values are: `percent`, `number`, `bytes`,
`bytes_per_second`, `per_second`, `seconds`, `celsius`, `yes_or_no`, `text` or `time`.
A metric that's `text` or `time` has no numbers, so it can't be charted, combined
across hosts or compared in an alert rule: it says what something is now, such as a
drive's model.

A metric's name is two or more parts joined by dots, each of lowercase letters,
digits and underscores, starting with a letter, and up to 255 characters in all.
The first part is a template's key, or one of the
[keys MaxNines' own metrics start with](templates.md#the-format).

```sh
curl -H "Authorization: Bearer $MAXNINES_API_KEY" "$MAXNINES_URL/api/v1/metrics"
```

```json
[
  {
    "name": "cpu.usage",
    "title": "CPU usage",
    "unit": "percent",
    "collector": "cpu",
    "description": "How busy the processors are, all cores together",
    "template": null
  }
]
```

## List a host's undescribed metrics

`GET /api/v1/hosts/{id}/metrics`

The metrics the host has sent that nothing describes: neither MaxNines nor a
[template](templates.md) says what they are, as when a template was deleted. The
host's page charts each under its own name, and each can be read by that name
[as any metric can](api-hosts.md#get-a-hosts-metric). They're in the shape the
[catalog](#list-metrics) lists metrics in, with the name as the `title`, the
first part of the name as the `collector`, and the `unit` only saying whether the values
are a `number`, `yes_or_no` or `text`. A host with none has an empty list.

```sh
curl -H "Authorization: Bearer $MAXNINES_API_KEY" \
  "$MAXNINES_URL/api/v1/hosts/$HOST_ID/metrics"
```

```json
[
  {
    "name": "myapp.queue_depth",
    "title": "myapp.queue_depth",
    "unit": "number",
    "collector": "myapp",
    "description": null,
    "template": null
  }
]
```

## Get current values

`GET /api/v1/metrics/current`

The latest headline numbers from every host that's reporting, by host ID, with when
each last sent a sample. A host's latest reading is current however long ago it was
read, and a host that isn't
[reporting](alerts.md#connected-but-sending-no-metrics) is left out.

```sh
curl -H "Authorization: Bearer $MAXNINES_API_KEY" \
  "$MAXNINES_URL/api/v1/metrics/current"
```

```json
{
  "22ad9264b6eb708ffdbedcd5cc073e5c": {
    "last_sample_at": "2026-11-06T04:44:39.545Z",
    "cpu_percent": 19.4,
    "memory_percent": 75.6,
    "disk_percent": 84.5,
    "disk_mount_point": "/"
  }
}
```
