# MaxNines

> **This is an experiment.** MaxNines is my attempt to find out what server
> monitoring (the kind Zabbix and Nagios have done for twenty years) looks
> like when it's rebuilt from nothing, in Rust, with an AI doing much of the
> typing. It works on my machines. It hasn't been run in anger anywhere else,
> things will change without notice, and I wouldn't point it at anything
> important yet.
>
> If that sounds like something you'd want to work on too, open an issue or
> find me on GitHub ([@sfreiberg](https://github.com/sfreiberg)).

MaxNines is fast, low-resource, open source monitoring software, written in Rust.
It's meant to be running and useful within minutes of installing it, with great
defaults instead of a pile of configuration.

![The overview, with every machine's health at a glance](docs/screenshots/overview.png)

![An agent's charts, updating live](docs/screenshots/charts.png)

## Goals

- **Fast and light.** A small agent that barely registers on the machines it
  watches, and a server that handles a large fleet on modest hardware.
- **Quick to set up.** Install the server, add agents, and see useful charts and
  alerts straight away.
- **Great defaults.** The things most people need to watch are covered out of the
  box, with sensible alerts, so configuration is for fine-tuning rather than
  getting started.
- **Open source and self-hosted.** It runs on your own machines and your data stays
  with you.

MaxNines is in early development and isn't ready for production use yet.

## Get in touch

If you'd like to help guide the project, we'd love to hear from you. What you need
from monitoring, what gets in your way today, and what you'd leave out are all
welcome and genuinely useful. Open an issue or start a discussion here on GitHub.
