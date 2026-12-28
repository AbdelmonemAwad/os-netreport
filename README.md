<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-netreport-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-netreport-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-netreport-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-netreport-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-netreport-light.svg" alt="os-netreport - A summary of the network by email, on a schedule. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-netreport/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-netreport?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-netreport/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-netreport/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17964"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17964/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#network-report-for-opnsense"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# Network Report for OPNsense

A plugin that emails a summary of your network on a schedule: how much data went through the
internet connection, whether the gateways dropped, what the DNS blocklists caught, what the IDS
saw, which devices were busiest, and how the firewall itself is doing.

I wanted something I could read over coffee instead of opening five pages of the GUI every
morning, so the report is a single HTML mail with the things that need attention at the top.

Tested on OPNsense 26.7.

![A daily report](docs/images/report-en_US.png)

*A daily report (sample data).*

<p align="center"><b>Contents:</b> <a href="#what-is-in-a-report">What is in a report</a> &middot; <a href="#features">Features</a> &middot; <a href="#alerts">Alerts</a> &middot; <a href="#screenshots">Screenshots</a> &middot; <a href="#where-the-data-comes-from">Where the data comes from</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#how-it-works">How it works</a> &middot; <a href="#translations">Translations</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#known-limitations">Known limitations</a> &middot; <a href="#in-the-xgs-image">In the XGS image</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#license">License</a></p>

## What is in a report

- **Needs attention**: gateway down or losing packets, outage alarms, new devices, high severity
  IDS alerts, temperature or disk above a threshold, SMART problems, an old configuration
  backup, the monthly data cap getting close.
- **Internet usage**: download and upload for the period, month to date, traffic through VPN
  tunnels, compared with the previous period.
- **Connection quality**: state, latency and loss of each monitored gateway, outage alarms in
  the period: each time it went down, as OPNsense's own log of its gateways has it.
- **VPN**: each IPsec, OpenVPN and WireGuard connection with its state now, its outages in the
  period and the time it was down, and who is connected now - user, address, since when and
  traffic, as each service counts it.
- **DNS filtering**: queries, blocked queries, most blocked domains, busiest clients.
- **Web activity by device**: for the devices asking most, the domains they asked for most, how
  many of their queries were blocked and which, and the hours they were active.
- **Security**: Suricata alerts by signature and source, CrowdSec alerts and active bans.
- **Applications**: the protocols Suricata recognised and the sites named in its TLS and HTTP
  records; with an ntopng API token set, ntopng's applications by traffic.
- **Devices**: devices online, devices seen for the first time (with the manufacturer), and the
  heaviest users.
- **Mail**: messages delivered, deferred, bounced and refused by the mail server, and the
  senders refused most.
- **Audit log**: sign-ins to the firewall (web GUI and SSH) per user and address, failed
  sign-ins per address, configuration changes - who, from where, on which page, when - and the
  rest of the audit log's entries. With only Highlights and Audit log ticked, a schedule is a
  compliance report: a record of the period from the firewall's own log, not a certificate.
- **Firewall health**: version, uptime, load, temperature, memory, disk, SMART, last backup,
  VPN tunnel state.

Each schedule picks which of these sections it includes. A new schedule has them all but the
Audit log; one made before the VPN, Web activity, Applications, Mail and Audit log sections
existed keeps the sections it had until they are ticked.

A schedule can also narrow its report:

- **Interface**: another network than the Local network (a guest network, say) - the devices
  online, new and known there, and their usage.
- **One device only**: one address - the lists per device (DNS clients, web activity, new
  devices and top talkers, alerts on connections it opened, devices that tried a
  command-and-control list, VPN sessions, the audit log) then show that device alone, while the
  totals stay the network's.

The report's head says which of the two it has.

## Features

- Any number of schedules: daily, on selected weekdays, or on a day of the month (including the
  last day). Each has its own time, period, language, sections and recipients.
- The period defaults to "since the previous scheduled report", so nothing is counted twice.
  Fixed periods (24 hours, 7 days, 30 days, previous calendar month, month to date) are also
  available.
- Reports in all 21 languages of the OPNsense GUI, or in whatever language the GUI is set to.
  Arabic and Persian reports are laid out right to left.
- Optional "only when something needs attention" mode, which skips quiet days.
- Alerts as things happen, by mail, a webhook or ntfy: a gateway or a VPN tunnel down and back,
  repeated failed logins, intrusion alerts, a device reaching a command-and-control list, a
  restart the hardware watchdog caused, a device joining the LAN for the first time (see
  [Alerts](#alerts)).
- If the firewall is off at the scheduled time, the report goes out when it comes back (up to
  12 hours late).
- Preview, download and "send now" buttons, a history of everything sent - with a recipient the mail
  server refused while it took the mail for the others, in its own words - and copies of sent
  reports kept on the firewall for a configurable number of days (with 0, none: those kept before go too).
- The report as a file, attached to its mail or downloaded from the page: HTML as the mail
  shows it, PDF for printing (Arabic and Persian right to left), or CSV with each table's rows
  for a spreadsheet.
- Mail goes through the SMTP server already configured for Monit, or a separate one.
- **Mask addresses** (General, off by default): every address, MAC address and device name in
  reports, alerts (mail, webhook, ntfy) and downloaded files is shown as a masked value -
  `ip-3f2a91`, `mac-07c1de`, `name-9b04e2` - the same for the same device from one report to the
  next, and not to be undone without a key kept on this firewall (`/var/db/netreport/anonymize.key`).
- **A weekly configuration backup by mail** (General, off by default): `config.xml`, encrypted with
  a password of its own the way System: Configuration: Backups encrypts a download (OPNsense's own
  `OPNsense\Backup\Local`), so that page restores it with the same password. Nothing is sent
  without a password, nor a file that is not encrypted, which is looked at each time; the report's
  system section says when the last one went, and it counts for the backup age warning.
  `configctl netreport backup` sends one now.

## Alerts

Besides the scheduled reports, the plugin sends an alert as soon as something happens. Every alert
goes through one layer (`alerts.py`), which hands it to each channel that is set; a channel that
fails does not stop the others, and each try is a line on the History tab with the result per
channel. All alerts are on by default (Settings tab, section *Alerts*; *Send alerts* turns them all
off). They are written in the *Alert language*, with times in the firewall's local time.

| Alert | When | Setting (default) |
| --- | --- | --- |
| Gateway down / back | A monitored gateway's state (dpinger, as **System → Gateways** shows it) has changed and held on two reads a minute apart: "down since" the first read that saw it, "back after" how long it was down. More than 3 changes in 15 minutes is one "flapping" alert instead, and nothing more until one state has held for 15 minutes. The changes counted are the raw reads, before the two-reads rule, on purpose: two one-minute blips within 15 minutes (four changes) are flapping. Gateways with monitoring off are skipped. | `gateway_alert` (on) |
| Repeated failed logins | One address failed to sign in to the web GUI, the API or SSH `login_fail_count` times within 10 minutes; the alert gives the count, the services, and how many different user names were tried with at most three of them cut to their first two characters (people type a password into the user field, so the names are never sent as they are). Every failed SSH try counts, several on one connection too; sshd's "Invalid user" and PAM's error beside a "Failed" line are the same try, and "Failed publickey" is not counted (an agent offering several keys logs it routinely). The address is the one at the end of the line, so a user name holding an address cannot put it in the alert. Then quiet for that address for 30 minutes. A failed API key is not counted: OPNsense logs no address for it. | `login_alert` (on), `login_fail_count` (5) |
| Intrusion alert | Suricata logged an alert of high severity (or high and medium) in `eve.json`: one alert per signature and source with the action (allowed or blocked), the destinations and the count, then quiet 30 minutes for that pair. | `ips_alert` (on), `ips_severity` (high only) |
| VPN tunnel down / back | An IPsec connection has no IKE session ESTABLISHED with a child SA INSTALLED (one still connecting, a peer that does not answer, is not up), a WireGuard peer's last handshake is 180 seconds old or older, an OpenVPN instance configured and enabled is not running (it exited, and took its management socket with it), its socket refuses, or a client instance is not connected; a server that is not running or refuses takes its clients down with it, and a client that left its server is down - with the same two reads as the gateways. A connection that has not been up since the plugin started following it is not reported down; a command that fails is unknown, never down. | `vpn_alert` (on) |
| Hardware watchdog reset | os-watchdog recorded that the hardware watchdog caused the last restart (`/var/db/os-watchdog/reset-reason.json`): its field `watchdog` true, where the record has the field (false is another cause, null that it cannot tell: no alert), or else bit 25 among the record's bits; one alert per boot, with the reasons. It is kept until a channel takes it - tried again each minute, and dropped after 24 hours - so that one tried before the WAN is up after the restart is not lost. | `watchdog_alert` (on) |
| Command-and-control list | A device of the firewall's own networks (IPv4 or IPv6) tried to reach an address on a command-and-control list that os-blocklists blocks with its log on, on its rule `Block Lists: blocklists_<id> out` or `... from inside` (a connection to one of the firewall's own addresses, which a list may hold, is not counted); one alert the first time an address is seen, with its name and MAC where they are known, the list, the destination and the time. The device is also listed in the report's security section. | `c2_alert` (on) |
| From other XGS plugins | What os-xgs-npu, os-quota and os-useridentity leave for this plugin (below): os-quota's when a quota comes near its limit and when it goes over; os-useridentity's when a domain controller it watches goes silent, when the directory does not answer, and when two users share an address. | `xgs_alert` (on) |
| New device | A device joined the local network for the first time (within five minutes). | `new_device_alert` (on) |

Each collector's first run only records where things are (log offsets, states, the last id), so
installing the plugin does not alert on old history (os-xgs-npu's alert files are the exception:
they are left there to be taken, and those already waiting are sent on the first run); with an alert off its collector still keeps
its place, so turning it on does not send the backlog.

Limits on each minute's pass, so that a storm or a pause does not flood the channels:

- One collector sends at most 10 alerts a minute. Past that, the rest are not sent: one line in
  the history says how many, for that collector and minute, however many they are ("Skipped", "N
  alerts of this kind held this minute (more than 10)", with the first five subjects), so a storm
  cannot push the rest of the history (its last 500 lines) out; and one more alert says how many:
  "N more alerts of the same kind", see the history. The alerts kept until they are sent -
  os-xgs-npu's alert files and anomalies (below), a watchdog reset - are not dropped at the cap:
  those past it wait for the next minute, with no history line. New alert files and new anomalies go first, and the retries of files and
  anomalies that failed after both, so the retries cannot crowd out what is new.
- The collectors have 45 seconds a pass. Those not yet run by then wait for the next minute, their
  places in the logs unmoved; and past it the alerts kept until they are sent wait for the next
  minute too. An alert of any other kind a collector has already
  read is still sent - so a pass can run past 45 seconds, by the time its channels take.
- A channel that did not answer in time (see Channels) is not tried again for the
  rest of that minute's pass for the alerts kept until they are sent: their result is "skipped: it did not answer earlier this minute", so ten of them cannot
  take ten times its time. That is a failure like any other: they stay kept for the next minute,
  when the channel is tried again. Every other alert (a gateway or VPN down, failed logins, the
  intrusion and command-and-control alerts) is not kept for a retry, so it is tried on
  every channel all the same - on a channel that ran out of time earlier in that pass, with 3
  seconds (the mail 3 for its connect and 3 for its message), so that a server that does not
  answer costs each of them seconds.
- When the last pass is more than 10 minutes old (the plugin was off, the firewall was down), the
  log readers - failed logins, intrusion alerts, command-and-control - start again from the end of
  their logs, as on a first run. And whatever they read, a log line whose own time is more than 10
  minutes old is not alerted.

### Channels

- **Mail** (`alert_mail`, on): the report's own mail server (Monit's or the custom one) and default
  recipients, as an HTML mail.
- **Webhook** (`alert_webhook_url`, empty = off): each alert is POSTed as JSON
  `{"source": "os-netreport", "host", "kind", "at", "subject", "text", "facts"}`, with one optional
  header line (`alert_webhook_header`, for example an `Authorization` header; kept on the
  firewall like a password, not shown again, and left as it is when the field is saved empty), a
  10 second timeout on each step and 15 seconds for the whole try (see below), and the server's
  certificate checked.
- **ntfy** (`alert_ntfy_server` and `alert_ntfy_topic`, both empty = off): the plain text POSTed to
  `<server>/<topic>` with ntfy's `Title`, `Priority` and `Tags` headers, and `alert_ntfy_token` as
  a bearer token when set. There is no default server, on purpose: a public server by default
  would send the firewall's events out by itself. On a public server anyone who knows the topic
  can read it.

Each channel's try has a time in all, whatever it is doing - the connect, the TLS handshake,
sending, or waiting for the reply or the mail server's greeting: 15 seconds for the webhook's and
ntfy's POST, and for the mail up to its message; from the moment the message goes, the mail server
has 60 seconds to say it took it (a server may take long to, while it has it). A real-time timer
in the cron process ends the try then, so a server that answers a byte at a time, or never, cannot
hold the minute's pass; the result is "no answer within 15 s" (or 60). A channel that ran out of
time earlier in the same pass has 3 seconds for the alerts not kept until sent ("no answer within
3 s"), the mail 3 for its connect and 3 for its message. A try that ran out goes no further, but a
server may have taken the alert before its answer was due: an alert counted as failed can still
arrive, and arrive twice with its retry. Once the mail server has taken the message the timer
stops, and the QUIT has 5 seconds in all: one it is slow to answer, or does not answer, is not a
failure, and only the first piece of its answer is read. The system's name lookup is the one step
the timer cannot cut: it ends at the resolver's own timeouts.

A webhook or ntfy server that answers with a redirect is not followed (the header or the token
would go along to whatever host it names): any 3xx is a failure, "the server answered with a
redirect to ...", which names only the scheme and host it points to (`https://host`): its path
and any user name or password are left out of the history and the system log, since a webhook's
address may carry its secret in the path. Only the reply's status is read, not its body.

*Send a test alert* on the Settings tab sends one to every channel that is set and shows what each
one answered (`configctl netreport testalert` does the same from a shell).

The same alert (its kind and key) is not sent twice within its quiet time, 30 minutes unless said
otherwise above. What the layer remembers - quiet times, log offsets, states - is in
`/var/db/netreport/alerts-state.json`.

While `/var` is full that file cannot be saved, and each minute's run reads as if the one before
had not been: a failed-login, intrusion or command-and-control alert goes again each minute while
its log lines are less than 10 minutes old, then nothing (`infected.json` cannot be written
either); and once the last run that could save is more than 10 minutes old, those log readers
start again from the end of their logs, so what is logged after that is not alerted, then or
later. A gateway's or a VPN tunnel's change is saved before it is said, so none is said while the
disk is full: with room again it is said once its new state has held on two reads, with the
first as its time. A reset the hardware watchdog caused waits for room, then goes as above.
os-xgs-npu's alert files go once each (a file is removed once sent), and its anomalies wait
(below).

### Files shared with other plugins

- **Taken from os-quota** (none existing is normal): `/var/db/os-quota/alerts/*.json`, a quota near its
  limit or over it, one alert a file in the same form as os-xgs-npu's below, taken the same way and under
  the same setting; its failing files are kept apart from os-xgs-npu's, as the two may hold one name.
- **Taken from os-useridentity** (none existing is normal): `/var/db/os-useridentity/alerts/*.json`, the
  alerts its Settings page speaks of, in the same form, taken the same way and under the same setting, its
  failing files kept apart too. A name that starts with a dot is a file still being written.
- **Taken from os-xgs-npu** (neither existing is normal):
  - `/var/db/os-xgs-npu/alerts/*.json`, one alert a file
    (`{"source", "kind", "at", "subject", "text", "facts"}`): sent, then removed; kept while every
    channel fails and tried again each minute, and removed after 24 hours; a file is removed
    only once it was sent or is 24 hours old. Files already waiting
    when the plugin first runs are taken too, on purpose: they are left there to be taken. A
    retry is silent: the history has one line at the first failure, one when a send succeeds,
    and one when the file is dropped. Only regular files are taken: a symbolic link is not
    followed (nor sent, nor removed), and a file is removed only if it is still the one that was
    read (the same inode and size), so an alert written over it in the meantime goes the next
    minute. Each file is taken on its own: one that cannot be sent (its record is not what it
    should be) is kept, as a failure, and logged, and stops none of the files after it. `at` is
    read as the anomalies' below; a file with a time that is not one is sent with the file's
    time.
  - `/var/db/os-xgs-npu/anomaly/alerts.jsonl`, one `{"id", "at", "host", "kind", "message",
    "source"}` a line, `id` counting up from 1: what is above the last id sent is sent; ids all
    below it mean the file was started again, and it is read from the start. An anomaly no
    channel took is kept and tried again each minute like the files above (the same history
    lines), and dropped after 24 hours. At most 1000 are kept waiting; past that the oldest are
    dropped, and one line in the history and the system log says how many. The last id moves one
    anomaly at a time, as each is taken, so one that cannot be sent (it stays pending) or a run
    stopped half way loses none after it (the one it was sending is tried again, after the new
    ones). While the alert state cannot be saved (a full `/var`), no anomaly is sent: the next run
    would read the state as it was and send it again, each minute. Each new one is saved as
    waiting before it goes, so one in flight when the disk fills goes again once there is room.
    Once there is room they go, ten a minute at most (the collector's cap),
    and those kept 24 hours are dropped then, one line in the history saying how many. `at` is
    ISO 8601 or Unix seconds
    (milliseconds are recognised); an anomaly with a time that is not one, or none a date can hold (a number of hundreds of digits), is sent with
    the time it was read.
  - In both, a lone surrogate (a `\ud800` escape, which no mail, system log or web page can
    carry) is replaced by `?` where the file or the line is read, in every key and value, so such
    an alert is sent like any other.
- **Written for os-portguard**: `/var/db/netreport/infected.json`,
  `{"<address>": {"first", "last", "count", "list", "mac", "name"}}` - the addresses of the
  firewall's own networks that os-blocklists blocked on their way to a command-and-control list
  (never one of the firewall's own addresses), the times in Unix seconds, the os-blocklists feed id,
  and the device's MAC and name where they are known. An entry whose last blocked connection is
  more than 7 days old is dropped; the file is written whole. A command-and-control list is a feed
  of os-blocklists marked `"c2": true` in its `feeds.json` - Feodo Tracker and ThreatFox since
  os-blocklists 1.0.3 - or, with an older os-blocklists whose feeds carry no such mark, `feodo`
  (abuse.ch Feodo Tracker). The file is removed with the plugin.

### Where the alerts are read from

| Alert | Source |
| --- | --- |
| Gateways | `pluginctl -r return_gateways_status` (dpinger) |
| Failed logins | `/var/log/audit/audit_YYYYMMDD.log`. For every failed login of the web GUI, of the API's user and password or of another service, OPNsense 26.7 writes one warning under the program `audit`: `user <name> could not authenticate for <service>. [using <service class> + <authenticator class>] at <address>`; that line is counted, once, and its service goes into the alert. Not counted: the debug line OPNsense may write before it (`... failed authentication for ...`), the login page's `Web GUI authentication error for '<name>' from <address>` (the same try), and `... could not authenticate for <service>, failed constraints on ...` (the right password for an account that is disabled or expired). A failed API key is logged as `uri ... authentication failed for api key ...`, with no address, so it cannot be counted per address and is not counted at all. sshd's failures are there too (facility auth), under the program `sshd` or `sshd-session` (OPNsense 26.7). A line is read only by the patterns of its program: the `audit` line by the web GUI's, sshd's by the SSH ones. When password logins are allowed, OPNsense's "System" authentication also answers for the PAM services (`sshd`, `login`, `su`, `sudo`), and `audit` may then write its line for `sshd` beside sshd's own `Failed password` line of the same try: the `audit` line is not counted for those services, so SSH is counted from sshd's lines alone. The audit log's destination folds a line repeated within seconds into "Last message '...' repeated N times"; such a line counts as N more of the line it folds, but only when it directly follows that line in the same file (syslog-ng writes it there): after the reader started again (a pause, a rotated file, a log grown too fast to read whole) or with another line between them, a fold counts nothing, so it cannot multiply a line read long before. A new day's file is not such a restart for the day before's: a fold at the end of that file, read just after midnight, still counts. |
| Intrusion alerts | `/var/log/suricata/eve.json` |
| VPN tunnels | `configctl ipsec list status`, `configctl wireguard show`, `configctl openvpn connections client,server`. Which OpenVPN instances there are comes from `/conf/config.xml`: the instances of the OpenVPN model (`OPNsense/OpenVPN/Instances/Instance`, `enabled` 1, by uuid) and the legacy servers and clients (`openvpn/openvpn-server`, `openvpn/openvpn-client`, without `disable`, by vpnid). One that is neither there nor listed by configctl has been removed and is forgotten. |
| Command-and-control | `/var/log/filter/filter_YYYYMMDD.log` (folded lines given back as for the audit log), the rule's description from `/tmp/rules.debug` (the way the firewall's live log names its rules) |

## Screenshots

The GUI below is shown in Arabic, with the right-to-left layout from
[opnsense-rtl](https://github.com/AbdelmonemAwad/opnsense-rtl); in English it is laid out the usual way.

| Schedules | Editing a schedule |
| --- | --- |
| ![Schedules](docs/images/gui-schedules-ar.png) | ![Editing a schedule](docs/images/gui-dialog-ar.png) |

The same report in Arabic: [docs/images/report-ar_SA.png](docs/images/report-ar_SA.png).

The newer sections, from previews on lab appliances (2026-11-18; addresses hidden): the VPN section with
its highlight, from an XGS 3300 whose IPsec tunnel to an appliance taken out of the lab was down, and the
web activity, applications and mail sections from an XGS 136 with no mail server.

| VPN | Web activity, applications, mail |
| --- | --- |
| ![The VPN section](docs/images/report-sections/vpn-en_US.png) | ![Web activity, applications and mail](docs/images/report-sections/web-apps-mail-en_US.png) |

In Arabic: [VPN](docs/images/report-sections/vpn-ar_SA.png),
[web activity, applications and mail](docs/images/report-sections/web-apps-mail-ar_SA.png).

The report as a file, and a schedule's filters (2026-11-18, the second XGS 3300; addresses hidden): the
schedule's new fields - Interface, One device only, the attachment's format and the Audit log section -
and the download button's choice of format; then pages of PDFs it made: a report for one device in
Arabic, right to left, and a compliance report (Highlights and Audit log only) that arrived by mail as a
PDF at its scheduled time.

| A schedule's filters and attachment | Download |
| --- | --- |
| ![The schedule's new fields](docs/images/report-files/gui-dialog-ar.png) | ![The download dialog](docs/images/report-files/gui-download-ar.png) |

| One device, PDF in Arabic | Compliance report, PDF in Arabic |
| --- | --- |
| ![A report for one device as a PDF](docs/images/report-files/pdf-device-ar.png) | ![A compliance report as a PDF](docs/images/report-files/pdf-compliance-ar.png) |

In English: [the schedule's fields](docs/images/report-files/gui-dialog-en.png),
[download](docs/images/report-files/gui-download-en.png),
[the audit log of one device, PDF](docs/images/report-files/pdf-audit-en.png).

Mask addresses and the weekly configuration backup (2026-11-19, the second XGS 3300): the two new
parts of the settings. On that box and on an XGS 136 a masked report and its CSV held none of the
box's own addresses, MAC addresses or DHCP names; a backup with no password set was refused and
nothing was mailed; with one set, the backup sent at its scheduled time was decrypted by OPNsense's
own `OPNsense\Backup\Local` and equal to `config.xml`, and the password was in no log or mail.

| In Arabic | In English |
| --- | --- |
| ![Privacy and the weekly backup](docs/images/privacy-backup/settings-ar.png) | ![Privacy and the weekly backup](docs/images/privacy-backup/settings-en.png) |

## Where the data comes from

The plugin reads what OPNsense already records, and counts one thing itself: each device's traffic,
where NetFlow cannot give it (see [Per-device usage](#per-device-usage)). Sections whose source is
missing simply show "no data".

| Section | Source | Needed |
| --- | --- | --- |
| Internet usage | vnstat | `os-vnstat` plugin |
| Connection quality | dpinger gateway monitoring; outages from OPNsense's log of its gateways (`/var/log/gateways/gateways_YYYYMMDD.log`: each change of a gateway's state into `down`) | gateway monitoring enabled |
| VPN | `configctl ipsec list status`, `openvpn connections`, `wireguard show` (what each status page reads); outages from the alerts' tunnel watch | a VPN configured |
| DNS filtering | Unbound query database | Unbound with reporting enabled |
| Web activity by device | Unbound query database, by client | Unbound DNS statistics on (Reporting: Unbound DNS, its settings) |
| Security | Suricata `eve.json`, `cscli` | Intrusion Detection, `os-crowdsec` (optional) |
| Applications | Suricata `eve.json` (`app_proto`, TLS SNI, HTTP Host); ntopng's REST API | Intrusion Detection with its HTTP logging and its TLS logging extended (a TLS record names its site only then); `os-ntopng` and an API token (optional) |
| Devices | ARP table, host discovery; per-device usage from NetFlow, or from pf's states counted by the plugin (below) | nothing; NetFlow (Reporting: NetFlow) is read where it captures the local interface |
| Mail | the mail server's log, `/var/log/postfix/` | `os-postfix` |
| Audit log | `/var/log/audit/audit_YYYYMMDD.log`: the web GUI's `Successful login for user '<name>' from: <address>`, sshd's `Accepted <method> for <name> from <address> port <n>`, the failed sign-ins as the login alert reads them (see [Where the alerts are read from](#where-the-alerts-are-read-from)), and `user <name>@<address> changed configuration to <backup> in <page> <description>`, which OPNsense writes with every save | nothing (OPNsense keeps the audit log for as long as System: Settings: Logging says) |
| Firewall health | sysctl, `smartctl`; the last remote backup from the system log (see [Known limitations](#known-limitations)) | `os-smart` for SMART (optional) |

### Per-device usage

The Devices section's heaviest users - each device's download and upload in the period - come from
one of two places, chosen for each report's network (the Local network, or a schedule's Interface):

- **NetFlow**, OPNsense's own (Reporting: NetFlow, with its local collection on), where it captures
  that network's interface on a firewall that forwards every connection itself: a plain OPNsense
  with NetFlow on its LAN reads it as before.
- **pf's states, counted by the plugin**, wherever NetFlow does not see that network's traffic:
  - os-xgs-npu is installed: the appliance's coprocessor forwards connections, and NetFlow sees
    none of what it forwards;
  - the interface is a bridge: OPNsense's NetFlow hooks the bridge's own input, and what comes in
    on a member port passes it by. Every XGS appliance's LAN is a bridge;
  - or NetFlow does not capture the interface with its local collection on, where it has nothing
    to give.

  In a test on two XGS appliances on 2026-12-02 a device moved 53.6 MB through one and 53.7 MB
  through the other (IP bytes both ways, as the far end counted them); NetFlow on the bridge saw
  2,022 and 5,741 packets of about 70,000, none of its records had reached its collector when the
  report was read, and the report showed 0 B for the device on both. os-quota, which counts its
  quotas from pf's states, came within 400 bytes on the first and to the byte on the second.

  The plugin's own count, tried from its pull request (#62) on 2026-12-06 before 1.0.10: a device
  sent a known 53.7 MB in 4 connections through the bridge, and the heaviest users showed it to the
  byte on the second XGS 3300 (vendor version 22), and 624 B more on the XGS 136 (vendor version
  21) - the path check's own pings from the same host
  ([1.0.10's notes](https://github.com/AbdelmonemAwad/os-netreport/releases/tag/v1.0.10)).

The plugin counts only the networks a schedule's report lists the heaviest users of - its Devices
section in it, the schedule on or off - and reads nothing where no report does. The count is
os-quota's way (its README's "How a host is counted"): once a minute the scheduler reads
`pfctl -vvs state`, after the alert collectors; a routed connection's states, one on each interface
it crosses, count once; what each connection gained since the last read is added to the device at its end - what it
sent is its upload, what it received its download, to and from the firewall itself too; one older
than the count counts from its first read on, never what it carried before. Where os-xgs-npu is
installed, pf's states hold what the coprocessor forwarded when its **Count hardware traffic in pf**
(XGS: Settings) is on, as it is by default; with it off while its offload and flow maker are on,
the report says that a connection in hardware is counted for its first packets only.

The counts are kept in `/var/db/netreport/usage.db` by 5 minutes, merged into the hours of the
firewall's clock after two days and kept 62 days. Under the list the report says from when its
network's count is whole where that is inside the period - the first read that counted that
network, or the first after the plugin was off, after no report needed it, or after the firewall was
off for more than ten minutes - and that nothing was counted yet where nothing was. A `usage.db` the
database cannot read is set aside as `usage.db.bad`, with one line in the system log, and the count
begins again in a new file.

## Installation

The plugin is not in the OPNsense plugin repository yet, so there is no
`pkg install os-netreport`. Install one of its signed
[releases](https://github.com/AbdelmonemAwad/os-netreport/releases):

- **From XGS: Updates**, where [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) is
  installed: its *Plugins* tab lists the plugin with its latest release, and **Install** takes that
  release only as signed with the project's release key, and runs the installer it carries.
- **By hand**, anywhere else: take three files of the latest release -
  `os-netreport-<tag>.tar.gz`, `release.json` and `release.json.sig` - and the release key's
  public half, `xgs-release-key-13ed7f86.pub`, from this repository's
  `src/opnsense/scripts/netreport/release-keys/` (its fingerprint is on
  [Is your copy official?](https://npuforge.org/official/#signed-releases)). In the folder that
  holds them, as root:

  ```sh
  openssl pkeyutl -verify -pubin -inkey xgs-release-key-13ed7f86.pub -rawin -in release.json -sigfile release.json.sig
  sha256 os-netreport-<tag>.tar.gz
  tar -xzf os-netreport-<tag>.tar.gz -C /root
  sh /root/os-netreport-<tag>/install/install.sh
  ```

  Run the last two lines only when OpenSSL answers "Signature Verified Successfully" and `sha256`
  prints the digest that `release.json` gives as `sha256` - the checks an update makes.
- **From the release's package**, `os-netreport-<version>.pkg`, with `pkg add`. The release
  key does not sign the package; GitHub signs it as a file of the release, and
  `gh release verify-asset <tag> os-netreport-<version>.pkg -R AbdelmonemAwad/os-netreport`
  checks it.

Then open **Reporting → Network Report** (**XGS → Network Report** when os-xgs-npu is installed),
check the mail settings on the Settings tab
(the *Save and send test message* button is the quickest way), and add a schedule.

### Building from main (development, unsigned)

`main` is not a release, and nothing signs it. To try it, build a package from it - on the firewall,
in one command. Building needs no root and installs nothing.

```sh
fetch -o /tmp/netreport.tar.gz https://github.com/AbdelmonemAwad/os-netreport/archive/refs/heads/main.tar.gz
tar -xzf /tmp/netreport.tar.gz -C /tmp
cd /tmp/os-netreport-main
sh tools/make-package.sh -o /tmp -c net
```

It tells you where it put the package, its digest, and which commit it came from:

```
/tmp/os-netreport-1.0.pkg
SHA256 fa87eefb3acd9c1d2094e00e7816a84ae2f52804fb5c195cecea9f64b5f1c417
commit 3ba5f0ad1
built on OPNsense 26.7 amd64
```

The digest is of the file you just built. Two builds of the same commit do not
produce the same digest unless the commit date is passed in, because otherwise every
file in the archive carries its own mtime:

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) sh tools/make-package.sh -o /tmp
```

Read it before you install it. Nothing about a package file makes it trustworthy, and both of
these questions are answered out of the file itself, without touching the machine:

```sh
pkg info -F  /tmp/os-netreport-*.pkg      # version, licence, dependencies, description
pkg info -lF /tmp/os-netreport-*.pkg      # every file it will write, and it writes no others
```

Then, as root:

```sh
pkg add /tmp/os-netreport-*.pkg
```

A newer version goes on over an installed one with `pkg add -f`. Settings in `config.xml` and
state under `/var/db` survive, because pkg replaces only the files the package owns.

<details>
<summary>Installing by hand instead, with no package</summary>

`install/install.sh` does the same work and is what existed before there was a package:

```sh
fetch -o /tmp/netreport.tar.gz https://github.com/AbdelmonemAwad/os-netreport/archive/refs/heads/main.tar.gz
tar -xzf /tmp/netreport.tar.gz -C /root
sh /root/os-netreport-main/install/install.sh
```

The difference is only in the bookkeeping: pkg does not know the files are there, so
`opnsense-version -c os-netreport` answers *not installed* on a machine where the plugin is
running, and removal is `install/uninstall.sh` rather than `pkg delete`.

</details>

### Removing it

```sh
pkg delete os-netreport
```

That is for the package. Installed by its installer - from XGS: Updates or by hand - it is removed by
the `install/uninstall.sh` in the tree of the release installed, unpacked as above:
`sh /root/os-netreport-<tag>/install/uninstall.sh`.

Settings stay in `config.xml` and the history in `/var/db/netreport`, so a reinstall
picks up where it left off. So do the GUI strings merged into OPNsense's catalogues, and their
record beside the history (`i18n-owned.json`), so that a reinstall still corrects them, and the
per-device counts (`usage.db`). The alerts' places in the logs (`alerts-state.json`),
`infected.json` and the last count's connections (`usage-conns.json`) go with the plugin: a later
install starts from where the logs are then, and counts from its own first read.

### What a package outside the OPNsense repository does not get

It is not upgraded by **System → Firmware → Updates**, because that only offers what the
OPNsense repository carries, and this is not in it. A firmware update does not remove it —
the files are pkg's, and OPNsense does not delete packages it did not install — but it will
not be updated either. Build a new package from a newer tag and `pkg add -f` it.

## How it works

- `src/opnsense/scripts/netreport/netreport.py` builds and sends the reports. Cron runs it every
  minute (`/usr/local/etc/cron.d/netreport`); it runs the alert collectors, counts each device's
  traffic from pf's states where a report takes it from there (still while the run before is
  building its reports), sends whatever is due and scans the LAN for new devices every five minutes.
  A report, a preview and a download look at the devices there are at that moment too, and leave one
  they are the first to see to that scan, which alerts it.
- `src/opnsense/scripts/netreport/usage.py` is that count (see [Per-device usage](#per-device-usage)):
  one read of `pfctl -vvs state`, what each device moved since the last one, and the counts a
  report asks for.
- `src/opnsense/scripts/netreport/alerts.py` is the alert layer and its collectors (see
  [Alerts](#alerts)); `alerts.py test` sends a test alert.
- `src/opnsense/scripts/netreport/backup.php` encrypts `config.xml` for the weekly backup with
  OPNsense's own backup class; it takes the password on its standard input, never on a command line.
  What OPNsense writes for `openssl` meanwhile - the password and `config.xml` - is in a folder of that
  run's own (0700, in PHP's temporary folder), removed whole when it ends or is cut short after 120 s.
- `src/opnsense/scripts/netreport/pdf.py` writes the PDF, with nothing to install: Python's
  standard library and the DejaVu Sans font shipped beside it (`fonts/`, its licence in
  `fonts/LICENSE`), of which each PDF carries the letters it uses, so that any reader shows it;
  Arabic letters joined and lines ordered right to left by its own small bidi step. `netreport.py export <uuid> <html|pdf|csv>`
  is what the page's download button calls (configd action `netreport export`).
- The GUI (model, controllers, view) follows the usual OPNsense MVC layout. Settings are stored
  under `OPNsense/NetReport` in `config.xml`.
- Report texts live in `i18n/<locale>.json`, Arabic among them. The GUI's Arabic is in
  [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue with the rest of
  the GUI since 2026-10-22. GUI strings for the other languages are
  in `i18n/ui/<locale>.json` and are merged into the system catalogs by
  `merge_ui_translations.py`, which also runs when pkg writes a catalog
  (`/usr/local/share/pkg/triggers/os-netreport.ucl`) and at boot, because core updates replace
  those catalogs and an update that only installs packages does not reboot. A string a catalog
  already translates keeps OPNsense's words, unless the merge wrote it itself: what it wrote is
  recorded in `/var/db/netreport/i18n-owned.json`, and takes a corrected translation from a later
  release. Once the plugin is part of the official repository this step goes away, since its
  strings would then be translated through the normal OPNsense process.
- State, history and archived reports are kept in `/var/db/netreport`.

## Translations

English and Arabic are complete and in daily use. The other languages are first versions and
would benefit from a native speaker's review; corrections are welcome as pull requests.
`install/check_i18n.py` checks that every language file has the same keys and placeholders as
the English one.

## What is tested

The schedule dialog's first heading, **When to send**, and the merge record kept on removal
(#28), on the second XGS 3300 with OPNsense 26.7.9_1. The plugin was removed with its installed
version's own `install/uninstall.sh`, then installed from a `git archive` of the branch with
`install/install.sh`, with opnsense-arabic's branch for the Arabic catalogue.

On 2026-11-29, 20:41-21:05 UTC:

- **Before.** `schedule.xml` named the heading `When`, a word OPNsense's catalogues hold for the
  time column of its NTP page. The dialog's heading, as the page's controller builds it, was
  English in Japanese (`When`), and in Simplified and Traditional Chinese it read as "last
  received" and "elapsed time (When)". `When to send` was in 0 of the 20 catalogues.
- **The install.** rc 0 in 15 s, "translated strings added: 19, corrected: 0", config.xml
  unchanged. The Arabic catalogue came from opnsense-arabic's branch.
- **After.** `When to send` is in all 20 catalogues, in each with the wording of `i18n/ui` (and
  of opnsense-arabic for Arabic); `gettext` gives it in Japanese, both Chinese, German and
  Arabic, and the dialog's three headings are translated in those five. Entry by entry, each
  of the 19 catalogues the plugin merges into gained one entry and changed none; OPNsense's own
  `When` is the same in all 20 before and after.
- **A second install.** "added: 0, corrected: 0", the catalogues unchanged.
- **The page.** `/ui/netreport` answers 302 to the sign-in page before and after, never 500. The 8
  configd actions and `actions_netreport.conf` are unchanged, no error was logged, and the
  scheduler ran under the new install.

On 2026-11-30, 01:09-01:14 UTC, after the merge record's two changes:

- **Its mode.** Written anew by the install while it was absent: mode 0640, root:wheel, 1035 B, the
  19 locales of `When to send`. The same code writing into a scratch path gave 0640 under umask
  000, 022 and 077.
- **Removal.** `install/uninstall.sh` exited 0 and left none of the plugin's 14 paths; the record
  stayed byte for byte (same md5, mode 0640), and so did the merged strings.
- **Reinstall.** "added: 0, corrected: 0", the record not rewritten.
- The points of 2026-11-29 again: the same results, the page answering 302 after the install and
  after the reinstall.

Both times the appliance was put back as found and the project's `verify.sh` gave 10 passed, 0
failed, 1 worth a look.

Measured, not changed by this plugin: Norwegian (`no_NO`) has no locale in the base system of
OPNsense 26.7.9_1 (`setlocale` fails), so the page is in English there, though its catalogue
holds `When to send`.

On 2026-12-28, 22:04-22:38 UTC, on the second XGS 3300 with OPNsense 26.7.11: the changes after 1.0.11,
each step with 1.0.11 first and then with them. The mail server was a small one on the appliance itself
that refuses one address.

- **Outages.** The gateways' log of the week holds 60 lines of the gateway going down. 1.0.11's preview
  said *Outage alarms* 0, the new one 60.
- **A device that joins, and a preview at once.** 1.0.11's preview recorded the device, and the scan
  after it alerted nothing. With the change the scan found it new and the alert was mailed.
- **An alert in os-useridentity's form.** 1.0.11 left it in its folder; it is mailed within the minute.
- **A refused recipient.** 1.0.11 said that the mail went to both. The history and the page's answer now
  name the one refused, with the server's words: `550 5.1.1 no such person here`.
- **An encryption cut short**, a file of another backup beside it: 1.0.11 took the other's file away. It
  stays now.
- ***Keep sent reports* set to 0**, two copies kept: with 1.0.11 both were there a minute later and offered
  in the History tab. None is now.
- **Preview while the report's script gives no answer.** 1.0.11 said "The report was sent."; the page now
  says "No response from the report script."
- **The page.** Its three tabs, a preview, and the report as HTML, PDF and CSV, with no error in the
  browser's console.

Not tested:

- the dialog seen in a browser in Japanese, Chinese and Arabic: it is photographed at a later
  sitting with a signed-in browser;
- removal by `pkg delete` (`pkg/post-deinstall.sh`, changed the same way as `uninstall.sh`): only
  the hand installation ran, as the package is built at the release;
- the XGS 136 and a plain OPNsense without os-xgs-npu: this change was run on the second XGS 3300
  only.

## Known limitations

- Per-device usage only covers traffic that passes through the firewall; traffic between two
  devices on the same switch is not seen. It lists the local network's IPv4 addresses: what a
  device moves over IPv6 is not in it.
- Counted from pf's states, a state that goes within a minute of the last read takes what it
  carried after that read with it: OPNsense keeps a state after its last packet for 20 s (ICMP),
  30 s (a one-way UDP stream), 60 s (UDP both ways) and 90 s (a closed TCP connection) by default,
  so a read a minute sees most connections' ends, not every one.
- Counted from pf's states, a report whose period begins or ends inside one of the kept rows - 5
  minutes within two days, an hour after - takes that row in proportion to the part inside the
  period: a week's or a month's report whose time is not on the hour shares the hour it begins in.
- The "new device" list relies on the ARP table, so devices that are only on IPv6 are not
  detected. What is there at the first scan is recorded as known, not as new.
- A WireGuard peer counts as up while its last handshake is less than 180 seconds old. A peer
  that carries no traffic and has no persistent keepalive set handshakes less often, and reads as
  down; set a keepalive on such a peer, or turn the VPN alert off.
- The command-and-control alert needs os-blocklists' rule `Block Lists: blocklists_<id> from inside`
  (os-blocklists 1.0.3 and later add one for every command-and-control feed while Both ways is
  chosen) for devices behind the
  firewall's outbound NAT. pf matches os-blocklists' outbound rule (`... out`) after NAT and logs
  the firewall's own address as the source there (seen on an appliance: three tries out of three),
  which names no device and is left out; the `from inside` rule matches where the packet enters the
  firewall, before NAT, with the device's own address.
- The VPN section lists as tunnels the connections that should stay up: an IPsec connection with a
  remote address of its own, an OpenVPN client or server instance, a WireGuard peer this firewall
  sends a keepalive to. A road warrior - an OpenVPN server's clients, IPsec open to any address, a
  WireGuard peer with no keepalive - is a session, listed with who is connected now, and its comings
  and goings are no outages. Outages are counted from the log the tunnel watch keeps since 1.0.8 (62
  days, 200 entries a tunnel); a period that began earlier says from when it counts.
- "Connected now" counts a WireGuard peer while its last handshake is under 300 seconds old, as
  VPN: WireGuard: Status does; the tunnel watch's 180 seconds above decide a tunnel's outages.
- The Applications section reads Suricata's log for 60 seconds at most (the scheduler waits while a
  report is built), and says so when it stopped early. ntopng's figures are its totals since it last
  started, for the first interface it monitors.
- A secret field (the ntopng token, like the webhook header and the ntfy token) is kept when left
  empty, so it cannot be cleared from the page; with os-ntopng removed and no ntopng address set, a
  token left behind is not used.
- PDF is written with DejaVu Sans, which has no Chinese, Japanese or Korean letters: a report in
  those languages is attached and downloaded as HTML when PDF is chosen. Emoji are left out of a
  PDF.
- A PDF orders a mixed line with a small subset of the Unicode bidi rules: addresses, dates,
  domains and numbers inside Arabic text come out right, but a line that mixes the two
  directions in less common ways can be ordered differently from a browser.
- "One device only" keeps a VPN session when its address - the virtual address a road warrior
  got, else its own - is the device's.
- An interface a schedule covers is one with an IPv4 address of its own (the page offers no
  other); it is scanned for devices from the moment it is chosen, and what is there at that first
  scan is recorded as known, not as new. Should it go, or lose its address, the report says so in
  its head and shows the Local network's devices.
- Mask addresses finds addresses and MAC addresses in what a report says by their form, and device
  names where the report names a device (and in the VPN section a WireGuard peer's name and a
  session's user). A user name elsewhere - an administrator's in the audit log - is not masked, nor
  a domain name, which can name a device's owner as well. Reports archived before it was turned on keep
  what they said; the device list kept on the firewall itself is not masked.
- The weekly backup is the configuration only, as System: Configuration: Backups downloads it -
  not the RRD data or anything else that page can include.
- The last remote backup is the last one OPNsense's log names. Its Google Drive and SFTP backups write a
  line for each copy, and make one only when the configuration has changed: on a firewall left as it is
  for longer than the *Backup age warning* says (2 days by default), the last copy is that old, and still
  the current one. Its Git, Nextcloud and mail backups write no such line, so with one of them alone the
  report says that no backup was recorded. Set the warning to 0 where either is in the way.
- Some languages change word forms with the number (Polish, Russian, Ukrainian and others).
  The wording was chosen to read well for most numbers, but not every count is grammatically
  perfect.

## In the XGS image

[xgs-image-builder](https://github.com/AbdelmonemAwad/xgs-image-builder) builds an OPNsense image
for Sophos XGS appliances with this repository in it, installed at the image's first boot. It holds
no copy of this repository: every build takes `main` as it is that day, so a change merged here is
in the next image without anything being done there. What the image calls here - `install/install.sh` - is checked
from that side every day, so moving or renaming one of them is caught there; keep them where they are.

## Updates

An installed copy is updated to this repository's **releases** by hand: from **XGS: Updates**, its *Plugins*
tab ([os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu)), or with `/usr/local/opnsense/scripts/netreport/self-update.py`.
Nothing is installed on its own since 2026-10-20: an update runs when the appliance's owner starts it. It reads the
latest release's signed manifest and, when the release is ahead of what is installed, downloads the archive the
manifest names and runs the `install/install.sh` it carries - the same script a hand install runs. A change merged
on `main` reaches installed firewalls when it is released, not before; with no release published, nothing changes.

- **Signed releases** (since 2026-11-07). A release is installed only as signed with the project's release key. It carries
  `os-netreport-<tag>.tar.gz`, the tag's tree made by `git archive`; `release.json`, the manifest - the tag, its
  commit and date, the archive's SHA-256 and size; and `release.json.sig`, the manifest's Ed25519 signature, made by
  the project's private signing repository, never by this repository's CI. The public keys are installed in
  `/usr/local/opnsense/scripts/netreport/release-keys/`. A release whose signature does not verify with one of them,
  or whose archive is not the one signed, is not installed, and a release not signed is not offered. GitHub's API
  and npuforge.org's copy of it no longer choose what is installed, and the tag's commit is confirmed with GitHub
  before the download. A release is made a draft by `release.yml` and published only once it is signed.
- **Only forward.** What is installed is recorded in `/usr/local/share/os-netreport/installed.json` by
  the installer - the commit, from a git checkout or from the `.source-commit` stamp that an
  xgs-image-builder image or an update leaves in the tree. A firewall running something newer than
  the release - by the date signed - is not taken back; an install from before the stamp existed takes the
  latest release once.
- **What happened** is in the system log as `self-update`, in
  `/usr/local/share/os-netreport/update.json`, and the installer's output in `update.log` beside it.
- `/usr/local/opnsense/scripts/netreport/self-update.py check` says what it would do and changes nothing.

Tested by `tools/test-self-update.py`, which the checks run - releases made and signed in the test with
throwaway keys: what is taken and refused, and what an update installs - and on an XGS 3300 through the
*Plugins* tab: [signed releases, measured](docs/signed-releases.md).
How a release is laid down is tested by `tools/test-copy-files.py`: each file whole, by a rename, and none of
them where the disk has no room for all; and what the package's removal takes of a release installed over it.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Network Report looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl netreport selfcheck` runs it by
hand). Where something of a part no longer holds, that part alone is switched off - the rest of the plugin
and the traffic go on - and OPNsense's status, the bell in its header, names it, where it is in use, until a
later check passes again: within the hour, at the next boot or after the next update. Each part in use that is
switched off is an error line in the system log under `netreport`, which os-xgs-npu's problem reporter sends,
keeps or leaves as its owner chose.

| Part | Switched off | What it looks at |
|---|---|---|
| Configuration backup | A configuration backup is mailed only where its encryption, looked at again on the file to be mailed, is as it should be: config.xml never leaves the firewall in the clear. The reports and the alerts go on. | OPNsense's own backup encryption (OPNsense\Backup\Local, through backup.php) giving an encrypted file for a password made up at the check - its header, under it what openssl writes for a password, and none of config.xml's text in the clear, encoded or not - and that class, its encrypt() and the load_phalcon.php backup.php starts with still there. |

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is, on or off,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-netreport/selfcheck.json`. It cannot see what no file and no command shows: how OPNsense
behaves with real traffic.

<!-- selfcheck: end -->

## License

BSD 2-Clause, the same as OPNsense. See [LICENSE](LICENSE).

The photographs and screenshots under `docs/` are &copy; 2026 Abdelmonem Awad, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): use them freely, naming the author and linking here. Each carries that notice in a strip added below it.
