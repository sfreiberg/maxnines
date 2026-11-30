# Custom metrics

A custom metric is a number of your own: a command the agent runs that prints a value,
such as how many jobs are waiting in a queue. It's for measuring something, and
leaves deciding what's wrong to an [alert rule](alerts.md). For a plugin that also
says whether things are OK, which MaxNines alerts on itself, use a
[check command](check-commands.md).

## Defining one

A custom metric is defined in the agent's own config file, `agent.hcl`, by name:

```hcl
custom_metric "queue_depth" {
  command      = ["/usr/local/bin/queue-depth", "--name", "mail"]
  timeout_secs = 5
}
```

- `command` is the program, then each of its arguments. It runs directly, not through
  a shell, so there's no quoting to get wrong and nothing a shell would expand. For
  pipes, use `["/bin/sh", "-c", "..."]`.
- `timeout_secs` is how long it gets, from 1 to 60 seconds. It defaults to 10.
- A name has letters, digits, `.`, `-` and `_`. An agent can define up to 64.

Restart the agent after changing the file. Then list the names under **Custom
metrics** in a [config rule](api-config-rules.md) to read them on the hosts the rule
applies to. The server only chooses which names to read. It can never add a command or
change one, so whoever controls the server can't make a host run anything new. A name
the server asks for that a host doesn't define is an error on that metric, saying so.

## What a command prints

One number:

```text
12
```

Or a JSON object of up to 32 numbers, so one run can report several:

```json
{"depth": 12, "oldest_secs": 40}
```

Only the numbers are reported, never anything else the command prints, as it could
hold secrets. A command that fails, prints nothing it can read, or runs out of time
reports why, from a fixed set of messages, in place of its values. Up to 4 KiB of what
it prints is read.

## What's reported

| Metric | Unit | Series | What it is |
| --- | --- | --- | --- |
| `custom.ok` | Yes or no | Each custom metric | Whether its command worked |
| `custom.value` | Number | Each custom metric, and each name in its JSON object | Its value, or each of them |

A single number is a series named by the custom metric, such as `queue_depth`. Each
value of a JSON object is a series under the custom metric and its own name, such as
`queue_depth, oldest_secs`.
