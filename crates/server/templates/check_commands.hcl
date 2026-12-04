# Nagios-style plugins the agent's config defines as check commands. A plugin
# judges what it checks itself, with the thresholds it's run with, and says so
# by how it exits: 0 OK, 1 warning, 2 critical, 3 unknown. This alerts on that
# judgment, as the Drives template alerts on a drive's own. With no database,
# service or operating systems named, it runs on every host, and only a host
# that runs check commands has anything for it.

template "check_commands" {
  name        = "Check commands"
  description = "Alerts when a check command, a Nagios-style plugin, says something is wrong: a warning or unknown as a warning, critical as critical."

  # Unknown is a plugin that couldn't tell, which usually needs a look but
  # isn't an outage.
  alert "check_command_not_ok" {
    name             = "Check command not OK"
    warning          = "command.status == 1 || command.status == 3"
    critical         = "command.status == 2"
    for              = "1m"
    summary          = "Check command {{ series }} on {{ hostname }} isn't OK"
    resolved_summary = "Check command {{ series }} on {{ hostname }} is OK again"
  }
}
