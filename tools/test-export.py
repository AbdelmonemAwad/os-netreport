#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-netreport (https://github.com/AbdelmonemAwad/os-netreport). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
"""The report as a file (HTML, PDF, CSV) and in the mail, a schedule's filters (one interface, one
device), the audit section, the devices a report shows and records, the gateways' outages in it, the copies
kept of what was sent and a recipient the mail server refuses (netreport.py): on recorded-format input, with
no firewall behind it.

    python3 tools/test-export.py        prints one line a check, and exits 1 on any failure
"""
import contextlib
import csv
import datetime
import email
import importlib
import io
import json
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(os.path.dirname(HERE), 'src', 'opnsense', 'scripts', 'netreport')
failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


for missing in ('fcntl', 'syslog'):
    try:
        importlib.import_module(missing)
    except ImportError:
        stub = types.ModuleType(missing)
        stub.LOCK_EX = stub.LOCK_NB = stub.LOG_USER = stub.LOG_NOTICE = 0
        stub.flock = stub.openlog = stub.syslog = lambda *args, **kwargs: None
        sys.modules[missing] = stub
os.environ['SELFCHECK_RECORD'] = ''     # nothing switched off by the self-check, wherever this runs

sys.path.insert(0, SCRIPTS)
import netreport as nr  # noqa: E402

TOP = tempfile.mkdtemp(prefix='test-export.')
nr.CONFIG = os.path.join(TOP, 'config.xml')
nr.STATE_DIR = os.path.join(TOP, 'db')
nr.DEVICES_FILE = os.path.join(nr.STATE_DIR, 'devices.json')
nr.INFECTED_FILE = os.path.join(nr.STATE_DIR, 'infected.json')
nr.STATE_FILE = os.path.join(nr.STATE_DIR, 'state.json')
nr.HISTORY_FILE = os.path.join(nr.STATE_DIR, 'history.json')
nr.LOCK_FILE = os.path.join(nr.STATE_DIR, 'lock')
nr.ARCHIVE_DIR = os.path.join(nr.STATE_DIR, 'archive')
nr.LOGS = os.path.join(TOP, 'log')
os.makedirs(nr.STATE_DIR)
nr.AUDIT_LOGS = os.path.join(TOP, 'audit', 'audit_*.log')
os.makedirs(os.path.join(TOP, 'audit'))
LOGGED = []
nr.log = LOGGED.append

CONFIG = '''<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw</hostname><domain>lab</domain><language>en_US</language></system>
  <interfaces>
    <lan><if>igc1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>
    <opt2><if>igc2</if><descr>Guests</descr><ipaddr>10.0.0.1</ipaddr><subnet>24</subnet></opt2>
    <opt3><if>igc3</if><descr>Cafe</descr><ipaddr>dhcp</ipaddr></opt3>
  </interfaces>
  <OPNsense>
    <NetReport><general><lan_interface>lan</lan_interface></general><schedules>%s</schedules></NetReport>
  </OPNsense>
</opnsense>
'''


def settings(schedules=''):
    with open(nr.CONFIG, 'w') as fh:
        fh.write(CONFIG % schedules)
    return nr.Settings()


# ---------------------------------------------------------------- the filters' values

check('device filter: an address', nr.device_filter({'filter_device': ' 192.168.1.20 '}), '192.168.1.20')
check('device filter: IPv6 the short way', nr.device_filter({'filter_device': '2001:db8:0::5'}), '2001:db8::5')
check('device filter: empty', nr.device_filter({'filter_device': ''}), None)
check('device filter: not an address', nr.device_filter({'filter_device': '192.168.1.0/24'}), None)
check('device filter: no IPv6 scope (any text may follow the %)',
      nr.device_filter({'filter_device': 'fe80::1%x" + __import__("os").getcwd() + "'}), None)
check('norm: IPv6 written in full', nr.norm('2001:0db8:0000:0000:0000:0000:0000:0001'), '2001:db8::1')
check('norm: a scope left out', nr.norm('fe80::1%igb0'), 'fe80::1')
check('norm: not an address, as it is', nr.norm('host'), 'host')
check('addresses in a line', sorted(nr.addresses_in("from: 192.168.1.20, then [2001:db8::7]:500 and fe80::1%igb0.")),
      ['192.168.1.20', '2001:db8::7', 'fe80::1'])
check('host of an address with its port', nr.host_of('198.51.100.7:51820'), '198.51.100.7')
check('host of [IPv6]:port', nr.host_of('[2001:db8::7]:500'), '2001:db8::7')
check('host of an IPv6 address', nr.host_of('2001:db8::7'), '2001:db8::7')

s = settings('''<schedule uuid="a"><enabled>1</enabled><filter_interface>opt2</filter_interface></schedule>
<schedule uuid="b"><enabled>1</enabled><filter_interface>lan</filter_interface></schedule>
<schedule uuid="c"><enabled>0</enabled><filter_interface>opt9</filter_interface></schedule>
<schedule uuid="d"><enabled>1</enabled><filter_interface>../x</filter_interface></schedule>
<schedule uuid="e"><enabled>1</enabled><filter_interface>opt3</filter_interface></schedule>''')
check('report interfaces: other than the LAN, existing, with an address of their own (a schedule off too)',
      s.report_interfaces(), ['opt2'])
view = s.for_interface('opt2')
check('for_interface: the other network', (view.lan()[1].compressed, view.lan()[2]), ('10.0.0.0/24', '10.0.0.1'))
check('for_interface: the settings themselves untouched', s.lan()[1].compressed, '192.168.1.0/24')
check('for_interface: the LAN is the settings', s.for_interface('lan') is s, True)
check('for_interface: an interface the firewall lacks', s.for_interface('opt7') is s, True)
check('for_interface: empty', s.for_interface('') is s, True)
check('for_interface: an interface on DHCP (no network of its own)', s.for_interface('opt3') is s, True)

# ---------------------------------------------------------------- devices of a filtered interface

SCANS = {'igc1': {'02:00:00:00:01:01': '192.168.1.20'}, 'igc2': {'02:00:00:00:02:01': '10.0.0.30'}}
real_scan = nr.scan_devices
nr.scan_devices = lambda st, vendors=True: (dict(SCANS[st.lan()[0]]), {'02:00:00:00:01:01': 'Acme'} if vendors else {})
nr.hostnames = lambda st: {}
db, new, active = nr.update_devices(s)
check('first scan: nothing new (baseline)', new, [])
check('first scan: the guest device kept as baseline', (db['02:00:00:00:02:01']['if'], db['02:00:00:00:02:01'].get('baseline')), ('opt2', 1))
check('first scan: active is the LAN only', active, {'02:00:00:00:01:01': '192.168.1.20'})
check('first scan: the LAN\'s devices are baseline too, not a report\'s new devices', db['02:00:00:00:01:01'].get('baseline'), 1)
SCANS['igc1']['02:00:00:00:01:02'] = '192.168.1.21'
SCANS['igc2']['02:00:00:00:02:02'] = '10.0.0.31'
db, new, active = nr.update_devices(s)
check('second scan: a new LAN device is new', new, ['02:00:00:00:01:02'])
check('second scan: a new guest device is recorded, not alerted', ('02:00:00:00:02:02' in db, db['02:00:00:00:02:02'].get('baseline')), (True, None))
check('vendor of the LAN scan', db['02:00:00:00:01:01'].get('vendor'), 'Acme')
SCANS['igc1']['02:00:00:00:01:03'] = '192.168.1.22'
db, new, active = nr.update_devices(s, record=False)
check('a scan that records nothing: the device is shown', (new, active.get('02:00:00:00:01:03'), db['02:00:00:00:01:03']['ip']),
      (['02:00:00:00:01:03'], '192.168.1.22', '192.168.1.22'))
check('... and is still new to the scan after it', nr.update_devices(s)[1], ['02:00:00:00:01:03'])
check('... once', nr.update_devices(s)[1], [])
REAL_UPDATE = nr.update_devices

# ---------------------------------------------------------------- the audit log

DAY = datetime.datetime(2026, 11, 18)


def stamp(hour, minute=0):
    return (DAY + datetime.timedelta(hours=hour, minutes=minute)).astimezone().isoformat()


def aline(hour, minute, program, msg, pri=37):
    return f'<{pri}>1 {stamp(hour, minute)} fw.lab {program} 4242 - [meta sequenceId="1"] {msg}\n'


AUDIT = [
    aline(8, 0, 'audit', "/index.php: Successful login for user 'root' from: 192.168.1.20 (using local)"),
    aline(8, 0, 'audit', 'user root authenticated successfully for WebGui [using OPNsense\\Auth\\Services\\WebGui + OPNsense\\Auth\\Local]'),
    aline(8, 5, 'audit', 'user root@192.168.1.20 changed configuration to /conf/backup/config-1795000000.1234.xml in '
                         '/api/netreport/settings/set /api/netreport/settings/set made changes'),
    aline(8, 6, 'audit', 'user root@192.168.1.20 changed configuration to /conf/backup/config-1795000001.xml in '
                         '/firewall_rules.php Rule "allow guests" added'),
    aline(8, 7, 'audit', 'user (root) changed configuration to /conf/backup/config-1795000002.xml in /usr/local/etc/rc.syshook '),
    aline(8, 8, 'audit', 'user (root) changed configuration to /conf/backup/config-1795000004.xml in Standard input code '
                         'Standard input code made changes'),
    aline(9, 0, 'audit', "user alice@192.168.1.30 (root) changed configuration to /conf/backup/config-1795000003.xml in /ui/x X saved"),
    aline(9, 10, 'audit', 'user Secretpass could not authenticate for WebGui. [using OPNsense\\Auth\\Services\\WebGui + '
                          'OPNsense\\Auth\\Local] at 203.0.113.9', pri=36),
    aline(9, 11, 'audit', "/index.php: Web GUI authentication error for 'Secretpass' from 203.0.113.9"),
    aline(9, 12, 'sshd-session', 'Invalid user oracle from 203.0.113.9 port 50022'),
    aline(9, 12, 'sshd-session', 'Failed password for invalid user oracle from 203.0.113.9 port 50022 ssh2'),
    aline(10, 0, 'sshd-session', 'Accepted publickey for root from 192.168.1.20 port 51000 ssh2: ED25519 SHA256:AbCdEf0123'),
    aline(10, 30, 'sshd-session', 'Accepted publickey for root from 192.168.1.20 port 51002 ssh2: ED25519 SHA256:AbCdEf0123'),
    aline(10, 40, 'sshd-session', 'Accepted password for admin from fe80::1%igb0 port 51003 ssh2'),
    aline(10, 31, 'sshd-session', 'Received disconnect from 192.168.1.20 port 51002:11: disconnected by user'),
    aline(11, 0, 'audit', "/index.php: User logged out for user 'root' from: 192.168.1.20"),
    aline(11, 5, 'audit', 'user labuser could not authenticate for WebGui. [using OPNsense\\Auth\\Services\\WebGui + '
                          'OPNsense\\Auth\\Local] at 192.0.2.10', pri=36),
    aline(11, 5, 'audit', "Last message 'user labuser could n' repeated 4 times, suppressed by syslog-ng on fw.lab", pri=36),
    aline(23, 0, 'audit', "/index.php: Successful login for user 'late' from: 192.0.2.99"),
]
with open(os.path.join(TOP, 'audit', 'audit_20261118.log'), 'w', encoding='utf-8') as fh:
    fh.writelines(AUDIT)
with open(os.path.join(TOP, 'audit', 'audit_20260101.log'), 'w', encoding='utf-8') as fh:
    fh.write(aline(8, 0, 'audit', "/index.php: Successful login for user 'old' from: 192.0.2.98"))
start, end = DAY + datetime.timedelta(hours=7), DAY + datetime.timedelta(hours=22)
check('audit files: the period and the day before', [os.path.basename(p) for p in nr.audit_files(start, end)], ['audit_20261118.log'])
aud = nr.audit_events(start, end)
check('audit: there is a log', aud['ok'], True)
check('audit: sign-ins (GUI once, SSH three times; the second GUI line not counted)', aud['n_signins'], 4)
check('audit: sign-ins per user, address and service, newest first (a key\'s and a link-local one)',
      [(u, a, svc, n) for u, a, svc, n, _, _ in aud['signins']],
      [('admin', 'fe80::1', 'ssh', 1), ('root', '192.168.1.20', 'ssh', 2), ('root', '192.168.1.20', 'WebGui', 1)])
check('audit: failed sign-ins (GUI 1, SSH invalid + failed of one try 1, and 5 more from 192.0.2.10: one line, its fold 4)',
      aud['n_fails'], 7)
check('audit: a folded line counts as its repeats', [(r[0], r[1]) for r in aud['fails']], [('192.0.2.10', 5), ('203.0.113.9', 2)])
row = aud['fails'][1]
check('audit: failures of an address, its services and names cut', (row[0], row[1], row[2], row[3], row[4]),
      ('203.0.113.9', 2, ['WebGui', 'ssh'], 2, ['Se…', 'or…']))
check('audit: configuration changes, newest first',
      [(u, a, w) for _, u, a, w in aud['changes']],
      [('alice (root)', '192.168.1.30', 'X saved'), ('(root)', '', 'Standard input code'), ('(root)', '', '/usr/local/etc/rc.syshook'),
       ('root', '192.168.1.20', 'Rule "allow guests" added'), ('root', '192.168.1.20', '/api/netreport/settings/set')])
check('audit: the other lines of audit (not sshd chatter, not the same sign-in again)',
      [m for _, m in aud['other']], ["/index.php: User logged out for user 'root' from: 192.168.1.20"])
check('audit: nothing outside the period', any(u == 'late' for u, *_ in aud['signins']), False)
one = nr.audit_events(start, end, only='203.0.113.9')
check('audit of one device', (one['n_signins'], one['n_fails'], one['n_changes'], one['n_other']), (0, 2, 0, 0))
one = nr.audit_events(start, end, only='192.168.1.2')
check('audit of one device: not the lines of 192.168.1.20', (one['n_signins'], one['n_other']), (0, 0))
one = nr.audit_events(start, end, only='192.168.1.20')
check('audit of one device: its own other lines', one['n_other'], 1)
one = nr.audit_events(start, end, only='192.168.1.30')
check('audit of one device: its change only', [(u, w) for _, u, _, w in one['changes']], [('alice (root)', 'X saved')])
save_rows, nr.AUDIT_ROWS = nr.AUDIT_ROWS, 2
cut = nr.audit_events(start, end)
nr.AUDIT_ROWS = save_rows
check('audit: the newest AUDIT_ROWS, beside the full count', (len(cut['changes']), cut['n_changes']), (2, 5))
saved = nr.AUDIT_LOGS
nr.AUDIT_LOGS = os.path.join(TOP, 'none', 'audit_*.log')
check('audit: no log at all', nr.audit_events(start, end)['ok'], False)
nr.AUDIT_LOGS = saved

# ---------------------------------------------------------------- build_report with the filters

CALLS = {}


def record(name, value):
    def fn(*args, **kwargs):
        CALLS[name] = args
        return value
    return fn


nr.vnstat_volume = lambda dev, s, e: {'rx': 0, 'tx': 0, 'ok': False}
nr.vnstat_month = lambda dev: (0, 0)
nr.gateway_status = lambda: []
REAL_EVENTS, nr.gateway_events = nr.gateway_events, lambda s, e: {}
nr.dns_stats = record('dns', {'total': 10, 'blocked': 1, 'top_blocked': [], 'top_clients': [['192.168.1.20', 4]], 'ok': True})
nr.web_activity = record('web', {'ok': False, 'slow': False, 'devices': []})
nr.suricata_alerts = record('ids', {'total': 0, 'severe': 0, 'inbound': 0, 'inbound_severe': 0, 'out_total': 0,
                                    'out_severe': 0, 'sigs': [], 'srcs': [], 'out_sigs': [], 'out_hosts': []})
nr.crowdsec = lambda s: {'ok': False, 'alerts': 0, 'bans': 0}
nr.top_talkers = record('talkers', [('10.0.0.30', 2000, 1000)])
nr.vpn_report = lambda st, s, e: None
nr.mail_stats = lambda s, e, n: {'ok': False}
nr.suricata_apps = lambda s, e, n: {'ok': False}
nr.ntopng_apps = lambda st, n: ([], '')
nr.system_info = lambda st, t: {'version': '26.7', 'uptime': '1 h', 'load': '0', 'temp': 0, 'mem': '?', 'disk': '?',
                                'disk_pct': 0, 'smart_ok': True, 'smart': '', 'backup_ts': 1, 'backup': 'x', 'tunnels': []}
with open(nr.INFECTED_FILE, 'w') as fh:
    json.dump({'10.0.0.30': {'list': 'c2', 'count': 3, 'first': 1, 'last': 2},
               '10.0.0.31': {'list': 'c2', 'count': 1, 'first': 1, 'last': 2}}, fh)
nr.update_devices = lambda st, record=True: ({'02:00:00:00:01:01': {'ip': '192.168.1.20', 'first_seen': 0, 'if': 'lan'},
                                 '02:00:00:00:01:02': {'ip': '192.168.1.21', 'first_seen': start.timestamp() + 60},
                                 '02:00:00:00:02:01': {'ip': '10.0.0.30', 'first_seen': start.timestamp() + 60, 'if': 'opt2'},
                                 '02:00:00:00:02:02': {'ip': '10.0.0.31', 'first_seen': start.timestamp() + 60, 'if': 'opt2'},
                                 '02:00:00:00:02:03': {'ip': '10.0.0.32', 'first_seen': start.timestamp() + 60,
                                                       'baseline': 1, 'if': 'opt2'}}, [], {})
nr.scan_devices = lambda st, vendors=True: ({'02:00:00:00:02:01': '10.0.0.30'}, {})
SCHED = {'uuid': 'u1', 'description': 'Guests', 'language': 'en_US', 'top_n': '5', 'compare': '0', 'period': 'day',
         'sections': 'summary,dns,web,security,devices,audit', 'filter_interface': 'opt2', 'filter_device': '10.0.0.30'}
subject, page, text, issues = nr.build_report(s, SCHED, start, end)
check('filter: DNS asked for the device', CALLS['dns'][3:], ('10.0.0.30',))
check('filter: web activity asked for the device', CALLS['web'][3:], ('10.0.0.30',))
check('filter: alerts asked for the device', CALLS['ids'][3:], ('10.0.0.30',))
check('filter: top talkers on the guest network, for the device',
      (CALLS['talkers'][0].lan()[0], CALLS['talkers'][4:]), ('igc2', ('10.0.0.30',)))
check('filter: the head says both', ('Network: Guests' in page, 'Device: 10.0.0.30' in page), (True, True))
check('filter: new devices counted on the guest network (baseline not)', ('i_new_dev', [x for x in issues if 'new' in x[1].lower()]),
      ('i_new_dev', [('warn', nr.texts('en_US')['i_new_dev'].format(n=2))]))
check('filter: the new devices listed are the one device', ('10.0.0.30' in page, '10.0.0.31</td>' in page), (True, False))
check('filter: the infected list is the one device', ('<td>10.0.0.31' in page, '<td>10.0.0.30' in page), (False, True))
check('the audit section is there', '📋 Audit log' in page and 'Failed sign-ins' in page, True)
CALLS.clear()
cafe = dict(SCHED, filter_interface='opt3', filter_device='')
page3 = nr.build_report(s, cafe, start, end)[1]
check('filter: an interface on DHCP is said, and the Local network shown',
      ('Network Cafe: gone, or without an IPv4 address' in page3, CALLS['talkers'][0].lan()[0]), (True, 'igc1'))
check('filter: the new devices of the Local network then (not the guests\')',
      [x for x in nr.build_report(s, cafe, start, end)[3] if 'new' in x[1].lower()],
      [('warn', nr.texts('en_US')['i_new_dev'].format(n=1))])

# ---------------------------------------------------------------- the devices a report records

nr.scan_devices = lambda st, vendors=True: (dict(SCANS[st.lan()[0]]), {})
stand_in, nr.update_devices = nr.update_devices, REAL_UPDATE
PLAIN = dict(SCHED, filter_interface='', filter_device='', sections='summary,devices')
for enabled, joined, wanted_new in (('1', '02:00:00:00:01:04', ['02:00:00:00:01:04']), ('0', '02:00:00:00:01:05', [])):
    with open(nr.CONFIG, 'w') as fh:
        fh.write((CONFIG % '').replace('<general>', '<general><enabled>%s</enabled>' % enabled))
    SCANS['igc1'][joined] = '192.168.1.%d' % (30 + int(enabled))
    nr.build_report(nr.Settings(), PLAIN, start, end)
    check('a report on a firewall where the plugin is %s: a device it sees first is %s' % (
        ('on', 'left to the scan that alerts it') if enabled == '1' else ('off', 'recorded, as nothing else scans')),
          nr.update_devices(nr.Settings())[1], wanted_new)
s = settings()
nr.update_devices = stand_in

# ---------------------------------------------------------------- the gateways' outages, from OPNsense's log to the page

os.makedirs(os.path.join(nr.LOGS, 'gateways'))
with open(os.path.join(nr.LOGS, 'gateways', 'gateways_20261118.log'), 'w', encoding='utf-8') as fh:
    for hour, states in ((6, 'none -> down'), (7, 'down -> none'), (8, 'none -> down'), (9, 'down -> none'), (10, 'none -> loss'),
                         (11, 'loss -> down'), (12, 'down -> none')):
        fh.write(aline(hour, 0, 'dpinger', 'ALERT: WAN_GW (Addr: 192.0.2.1 Alarm: %s RTT: 1.9 ms RTTd: 0.3 ms Loss: 0.0 %%)' % states, 165))
gateways = {'WAN_GW': '1.9 ms', 'LTE_GW': '30.1 ms', 'LINKLOCAL_GW': '~'}
nr.gateway_status = lambda: [{'name': n, 'status': 'none', 'delay': d, 'loss': '0.0 %'} for n, d in gateways.items()]
nr.gateway_events = REAL_EVENTS
_, page4, _, issues4 = nr.build_report(s, dict(PLAIN, sections='summary,connection'), start, end)
row = '<td>%s</td><td><span class="ok">%s</span></td><td><span class="ltr">%s</span></td><td><span class="ltr">0.0 %%</span></td><td>%d</td>'
check('the gateways\' outages in the period, each gateway\'s in its row',
      [row % (n, nr.texts('en_US')['online'], gateways[n], count) in page4 for n, count in (('WAN_GW', 2), ('LTE_GW', 0))], [True, True])
check('... and together where attention is needed', ('warn', nr.texts('en_US')['i_outages'].format(n=2)) in issues4, True)
nr.gateway_status, nr.gateway_events = (lambda: []), (lambda s, e: {})

# the tunnels that are up, of how many there are: written from right to left "1 / 2" would read "2 / 1"
no_vpn, nr.vpn_report = nr.vpn_report, lambda st, s, e: {'tunnels': [
    {'name': name, 'up': up, 'since': None, 'outages': 0, 'down': 0} for name, up in (('Branch', True), ('Office', False))],
    'log_since': None, 'sessions': []}
check('the tunnels up, of all: kept in one piece', '<b>\u20661 / 2\u2069</b>' in nr.build_report(s, dict(PLAIN, sections='vpn'), start, end)[1], True)
nr.vpn_report = no_vpn

# ---------------------------------------------------------------- the page as blocks, CSV, PDF

blocks, lang, direction = nr.report_blocks(page)
check('blocks: language and direction', (lang, direction), ('en-US', 'ltr'))
check('blocks: the title, without its emoji', blocks[0], ('title', 'Network report — Home network'))
check('blocks: a subtitle next', blocks[1][0], 'subtitle')
heads = [b[1] for b in blocks if b[0] == 'h2']
check('blocks: the section headings, in order', heads, ['Needs your attention', 'Ad and malware blocking', 'Web activity by device', 'Security', 'Devices', 'Audit log'])
tables = [b for b in blocks if b[0] == 'table']
check('blocks: tables have their header row', all(t[1] for t in tables), True)
kpi = next(b for b in blocks if b[0] == 'kpis')
check('blocks: key figures as (value, label, note)', kpi[1][0][1], nr.texts('en_US')['queries'])
check('blocks: the footer as a muted line', blocks[-1][0::2], ('p', 'muted'))
page2 = ('<!DOCTYPE html><html dir="rtl" lang="ar"><head><style>x{}</style></head><body><div class="wrap">'
         '<div class="head"><h1>📊 \u062a\u0642\u0631\u064a\u0631</h1><p>\u0623\u0645\u0633 · <span class="ltr">2026-11-18</span></p></div>'
         '<div class="sec"><h2>🔐 VPN</h2><ul class="issues"><li class="bad">🔴 \u0639\u0637\u0644</li><li class="">🔵 \u0645\u0639\u0644\u0648\u0645\u0629</li></ul>'
         '<table><tr><th>A</th><th>B</th></tr><tr><td>x<br>y</td><td>=1+2</td></tr></table>'
         '<p class="muted">\u0645\u0644\u0627\u062d\u0638\u0629</p></div><div class="sec muted">\u062a\u0630\u064a\u064a\u0644</div></div></body></html>')
blocks2, lang2, dir2 = nr.report_blocks(page2)
check('blocks: Arabic is right to left', (lang2, dir2), ('ar', 'rtl'))
check('blocks: whole Arabic page', blocks2, [
    ('title', '\u062a\u0642\u0631\u064a\u0631'), ('subtitle', '\u0623\u0645\u0633 · \u20662026-11-18\u2069'), ('h2', 'VPN'),
    ('list', [('\u0639\u0637\u0644', 'bad'), ('\u0645\u0639\u0644\u0648\u0645\u0629', 'normal')]), ('table', ['A', 'B'], [['x\ny', '=1+2']]),
    ('p', '\u0645\u0644\u0627\u062d\u0638\u0629', 'muted'), ('p', '\u062a\u0630\u064a\u064a\u0644', 'muted')])

name, mime, data = nr.export_file(page2, 'S', 'csv', DAY)
check('csv: name and type', (name, mime), ('network-report-2026-11-18.csv', 'text/csv'))
check('csv: UTF-8 with a byte order mark', data[:3], b'\xef\xbb\xbf')
rows = list(csv.reader(io.StringIO(data.decode('utf-8-sig'))))
check('csv: rows with their section', rows, [
    ['\u062a\u0642\u0631\u064a\u0631'], ['\u0623\u0645\u0633 · 2026-11-18'], ['VPN', '', '\u0639\u0637\u0644'], ['VPN', '', '\u0645\u0639\u0644\u0648\u0645\u0629'], ['VPN', '', 'A', 'B'],
    ['VPN', '', 'x\ny', "'=1+2"], ['VPN', '', '\u0645\u0644\u0627\u062d\u0638\u0629'], ['VPN', '', '\u062a\u0630\u064a\u064a\u0644']])
check('csv: a number stays a number', nr._cell('-5'), '-5')
check('csv: no direction marks', nr._cell('\u20661.2 MB\u2069'), '1.2 MB')
check('csv: a formula is text', [nr._cell(x) for x in ('@SUM(A1)', '+cmd', '-x', '\tx')], ["'@SUM(A1)", "'+cmd", "'-x", "'\tx"])
name, mime, data = nr.export_file(page, 'S', 'html', DAY)
check('html: the page as it is', (name, mime, data), ('network-report-2026-11-18.html', 'text/html', page.encode('utf-8')))
zh = page.replace('lang="en-US"', 'lang="zh-CN"', 1)
check('pdf of a Chinese report is HTML', nr.export_file(zh, 'S', 'pdf', DAY)[:2], ('network-report-2026-11-18.html', 'text/html'))
name, mime, data = nr.export_file(page2, 'S', 'pdf', DAY)
check('pdf: name, type, a PDF', (name, mime, data[:5]), ('network-report-2026-11-18.pdf', 'application/pdf', b'%PDF-'))

# ---------------------------------------------------------------- the mail's file

check('attach: an old "1" is HTML', nr.attachment_of({'attach': '1'}, page, 'S', DAY)[1], 'text/html')
check('attach: an old "0" is none', nr.attachment_of({'attach': '0'}, page, 'S', DAY), None)
check('attach: none', nr.attachment_of({'attach': 'none'}, page, 'S', DAY), None)
check('attach: csv', nr.attachment_of({'attach': 'csv'}, page, 'S', DAY)[1], 'text/csv')
import pdf  # noqa: E402
real_render, pdf.render = pdf.render, lambda *a, **k: 1 / 0
check('attach: a PDF that fails goes as HTML', nr.attachment_of({'attach': 'pdf', 'description': 'D'}, page, 'S', DAY)[1], 'text/html')
check('attach: and says so in the log', any('pdf file failed' in x for x in LOGGED), True)
pdf.render = real_render

SENT = []


class FakeSMTP:
    def __init__(self, *args, **kwargs):
        self.sock = None

    def login(self, *args):
        pass

    def starttls(self, **kwargs):
        pass

    def sendmail(self, sender, rcpt, message):
        # as smtplib's: what the server said of each recipient it refused, while it took the mail for others
        SENT.append(message)
        return {who: (550, b'5.1.1 <%s>:\nno such user' % who.encode()) for who in rcpt if who.startswith('gone@')}

    def close(self):
        pass


nr.smtplib.SMTP = nr.smtplib.SMTP_SSL = FakeSMTP
ms = {'host': 'mail.example.com', 'port': 465, 'security': 'ssl', 'user': '', 'password': '', 'sender': 'fw@example.com'}
nr.send_mail(ms, ['a@example.com'], 'Subject', page2, 'text', ('network-report-2026-11-18.pdf', 'application/pdf', b'%PDF-1.4 x'))
msg = email.message_from_string(SENT[-1])
part = [p for p in msg.walk() if p.get_filename()][0]
check('mail: the file\'s type, name and bytes',
      (part.get_content_type(), part.get_filename(), part.get_payload(decode=True)),
      ('application/pdf', 'network-report-2026-11-18.pdf', b'%PDF-1.4 x'))
nr.send_mail(ms, ['a@example.com'], 'Subject', page2, 'text')
check('mail: without a file', [p.get_filename() for p in email.message_from_string(SENT[-1]).walk() if p.get_filename()], [])

# ---------------------------------------------------------------- a recipient refused, the history, the copies kept

BOTH = 'a@example.com, gone@example.com (refused: 550 5.1.1 <gone@example.com>: no such user)'
nr.mail_settings = lambda st: ms
nr.recipients_for = lambda st, schedule, m: ['a@example.com', 'gone@example.com']


def said(*argv):
    """what a command of netreport.py prints"""
    out, saved = io.StringIO(), sys.argv
    sys.argv = ['netreport.py'] + list(argv)
    try:
        with contextlib.redirect_stdout(out):
            nr.main()
    finally:
        sys.argv = saved
    return json.loads(out.getvalue())


def kept():
    return sorted(os.listdir(nr.ARCHIVE_DIR)) if os.path.isdir(nr.ARCHIVE_DIR) else []


def keep_days(days, schedules='<schedule uuid="u1"><enabled>0</enabled><description>Daily</description></schedule>'):
    with open(nr.CONFIG, 'w') as fh:
        fh.write((CONFIG % schedules).replace('<general>', '<general><enabled>1</enabled><keep_days>%d</keep_days>' % days))
    return nr.Settings()


check('refused: none refused is none', nr.send_mail(ms, ['a@example.com'], 'S', page2, 'text'), None)
check('refused: the server\'s words, on one line', nr.send_mail(ms, ['a@example.com', 'gone@example.com'], 'S', page2, 'text'),
      {'gone@example.com': '550 5.1.1 <gone@example.com>: no such user'})
check('refused: a test message says it', said('testmail'), {'status': 'sent', 'detail': BOTH})
s = keep_days(5)
check('refused: a report says it, on the page', nr.deliver(s, PLAIN, forced=True), {'status': 'sent', 'detail': BOTH})
check('refused: ... in the history', [(x['status'], x['recipients']) for x in said('history')], [('sent', BOTH)])
check('refused: ... and in the log', any('" to ' + BOTH in x for x in LOGGED), True)
nr.encrypted_config = lambda password: 'encrypted'
backup = {'backup_password': 'x', 'title': 'fw'}
check('refused: a configuration backup says it', nr.send_backup(type('S', (), {'get': staticmethod(lambda k, d=None: backup.get(k, d)),
                                                                             'hostname': staticmethod(lambda: 'fw')})),
      {'status': 'sent', 'detail': BOTH})
check('refused: ... in the history', said('history')[0]['recipients'], BOTH)

check('copies: the report sent is kept, and the history leads to it', [x['archive'] for x in said('history')], ['', kept()[0]])
old = os.path.join(nr.ARCHIVE_DIR, '20261101-080000-u1.html')
with open(old, 'w', encoding='utf-8') as fh:
    fh.write('x')
os.utime(old, (nr.time.time() - 6 * 86400,) * 2)
nr.archive(s, 'u1', page2)
check('copies: older than the days set: gone, the others stay', (os.path.exists(old), len(kept()) >= 1), (False, True))
os.unlink(os.path.join(nr.ARCHIVE_DIR, said('history')[1]['archive']))
check('copies: one that is gone is not offered by the history', [x['archive'] for x in said('history')], ['', ''])
nr.archive(s, 'u1', page2)
nr.run = lambda *a, **k: ''
sys.modules['alerts'] = types.SimpleNamespace(run_collectors=lambda *a: None, State=dict)
nr.count_usage_once = lambda st: None
nr.scheduler()
check('copies: kept while there are days to keep them', len(kept()) > 0, True)
keep_days(0)
nr.scheduler()
check('copies: with 0 days the ones of before go too, though no report is sent', kept(), [])
s = keep_days(5)
os.rmdir(nr.ARCHIVE_DIR)
with open(nr.ARCHIVE_DIR, 'w') as fh:           # no folder can be made there: as a disk that is full, no copy is written
    fh.write('x')
del LOGGED[:]
check('copies: one that cannot be written does not make a report that was sent a failed one',
      (nr.deliver(s, PLAIN, forced=True)['status'], said('history')[0]['status'], said('history')[0]['archive']), ('sent', 'sent', ''))
check('copies: ... and the log says so', any('could not be kept' in x for x in LOGGED), True)

print('%d checks, %d failed' % (checks, failures))
sys.exit(1 if failures else 0)
