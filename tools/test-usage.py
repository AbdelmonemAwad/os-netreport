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
"""Each device's traffic as the report's heaviest users give it (netreport.py top_talkers(), usage.py), on
the text `pfctl -vvs state` gives on OPNsense 26.7 (tools/fixtures/states-26.7.txt, os-quota's, every
address a documentation one) and on reads made up here in that format, with no firewall behind them.

THE TRUTH CHECK. A device sends a known amount in 4 connections through a bridged local network - what
the lab sent through two XGS appliances on 2026-12-02, its IP bytes there and back as the far end
counted them - and the firewall's states are read once a minute while it goes on, with what an
appliance does to them: the coprocessor's counts reaching one state of a connection before the other,
and a connection's last counts reaching pf after the transfer ended. The report's figure for the device
must be the truth to the byte. Beside it: a connection older than the count, counted from its first read
only; one that began and ended between two reads, whole; the firewall's own connections, never; a port
forward to a device; a pause and a gap, which start the count again; a read whose counts were kept and
whose connections were not, counted once; a network counted later, whole from its own first read; a
damaged database set aside; the rows merged into the hours of the firewall's clock, and a row at a
period's edge counted in proportion; what the report says under the list; only the networks a report's
Devices section needs; and plain OPNsense with NetFlow on its local interface, read from NetFlow as
before.

    python3 tools/test-usage.py         prints one line a check, and exits 1 on any failure
"""
import datetime
import importlib
import os
import sys
import tempfile
import time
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

sys.path.insert(0, SCRIPTS)
import netreport as nr  # noqa: E402
import usage  # noqa: E402
import ipaddress  # noqa: E402

TOP = tempfile.mkdtemp(prefix='test-usage.')
STATE = os.path.join(TOP, 'db')
os.makedirs(STATE)
nr.CONFIG = os.path.join(TOP, 'config.xml')
nr.STATE_DIR = STATE
nr.XGS_SCRIPTS = os.path.join(TOP, 'no-xgs')
nr.log = lambda msg: None
IFCONFIG = ('igb0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n'
            '\tinet 203.0.113.2 netmask 0xffffff00 broadcast 203.0.113.255\n'
            'bridge0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n'
            '\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n'
            '\tinet6 fe80::1%bridge0 prefixlen 64 scopeid 0x9\n'
            '\tinet 192.168.1.2 netmask 0xffffffff broadcast 192.168.1.2 vhid 1\n'
            'lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n'
            '\tinet 127.0.0.1 netmask 0xff000000\n')
nr.run = lambda cmd, timeout=60: IFCONFIG if cmd.startswith('/sbin/ifconfig') else ''

CONFIG = '''<?xml version="1.0"?>
<opnsense>
  <system><hostname>fw</hostname><language>en_US</language></system>
  <interfaces>
    <wan><if>igb0</if><ipaddr>dhcp</ipaddr></wan>
    <lan><if>%s</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>
    <opt2><if>igb2</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></opt2>
  </interfaces>
  <OPNsense>
    <NetReport><general><enabled>1</enabled></general><schedules>%s</schedules></NetReport>
    %s
  </OPNsense>
</opnsense>
'''
NETFLOW_ON = ('<Netflow><capture><interfaces>lan,wan</interfaces><egress_only>wan</egress_only><version>v9</version>'
              '<targets>127.0.0.1:2056</targets></capture><collect><enable>1</enable></collect></Netflow>')


def settings(lan_if='bridge0', extra='', schedules=''):
    with open(nr.CONFIG, 'w') as fh:
        fh.write(CONFIG % (lan_if, schedules, extra))
    return nr.Settings()


def dt(ts):
    return datetime.datetime.fromtimestamp(ts)


# ---------------------------------------------------------------- where the figures come from

check('source: a bridged local network - every XGS appliance\'s - is counted from pf\'s states',
      nr.usage_source(settings('bridge0', NETFLOW_ON)), 'states')
check('source: plain OPNsense with NetFlow on its local interface keeps NetFlow',
      nr.usage_source(settings('igb1', NETFLOW_ON)), 'netflow')
check('source: no NetFlow at all - pf\'s states, where the list was empty',
      nr.usage_source(settings('igb1')), 'states')
check('source: NetFlow capturing the interface without its local collection - pf\'s states',
      nr.usage_source(settings('igb1', NETFLOW_ON.replace('<enable>1</enable>', '<enable>0</enable>'))), 'states')
check('source: NetFlow on other interfaces only - pf\'s states',
      nr.usage_source(settings('igb1', NETFLOW_ON.replace('lan,wan', 'wan')).for_interface('lan')), 'states')
os.makedirs(nr.XGS_SCRIPTS + '-there')
saved_xgs, nr.XGS_SCRIPTS = nr.XGS_SCRIPTS, nr.XGS_SCRIPTS + '-there'
check('source: os-xgs-npu installed - pf\'s states, NetFlow on or not', nr.usage_source(settings('igb1', NETFLOW_ON)),
      'states')
check('hardware counted: os-xgs-npu with "Count hardware traffic in pf" as it comes (on)',
      nr.hardware_counted(settings('bridge0', '<XGS><general><offload>1</offload></general></XGS>')), True)
check('hardware counted: and off, offload and flow maker as they come (on)',
      nr.hardware_counted(settings('bridge0', '<XGS><general><count_to_pf>0</count_to_pf></general></XGS>')), False)
check('hardware counted: off with offload off - nothing in hardware, no note',
      nr.hardware_counted(settings('bridge0', '<XGS><general><count_to_pf>0</count_to_pf><offload>0</offload>'
                                              '<flow_auto>1</flow_auto></general></XGS>')), True)
check('hardware counted: off with the flow maker off - nothing in hardware, no note',
      nr.hardware_counted(settings('bridge0', '<XGS><general><count_to_pf>0</count_to_pf><offload>1</offload>'
                                              '<flow_auto>0</flow_auto></general></XGS>')), True)
nr.XGS_SCRIPTS = saved_xgs
check('hardware counted: no os-xgs-npu, nothing in hardware', nr.hardware_counted(settings('bridge0')), True)
check('the firewall\'s own addresses, virtual ones too, from ifconfig', nr.own_addresses(),
      {'203.0.113.2', '192.168.1.1', '192.168.1.2', 'fe80::1', '127.0.0.1'})
LAN_NET = '192.168.1.0/24'
SCHED_LOCAL = '<schedule uuid="s0"><enabled>1</enabled><sections>summary,devices</sections></schedule>'
SCHED_OPT2 = '<schedule uuid="s1"><enabled>0</enabled><filter_interface>opt2</filter_interface></schedule>'
SCHED_NO_DEVICES = '<schedule uuid="s2"><enabled>1</enabled><sections>summary,dns</sections></schedule>'
check('the networks counted: a schedule with the Devices section on the local network, and one - off, every section '
      'its own - on another interface',
      [str(n) for n in nr.usage_networks(settings('bridge0', '', SCHED_LOCAL + SCHED_OPT2))], [LAN_NET, '192.0.2.0/24'])
check('the networks counted: none where no report has the Devices section - nothing is read',
      (nr.usage_networks(settings('bridge0', '', SCHED_NO_DEVICES)), nr.usage_networks(settings('bridge0'))), ([], []))
check('the networks counted: none where every report takes NetFlow\'s',
      nr.usage_networks(settings('igb1', NETFLOW_ON, SCHED_LOCAL)), [])

# ---------------------------------------------------------------- pf's states, as 26.7 writes them

FIXTURE = open(os.path.join(HERE, 'fixtures', 'states-26.7.txt'), encoding='utf-8').read()
devices = usage.Devices([ipaddress.ip_network('192.0.2.0/24'), ipaddress.ip_network('2001:db8:1::/64')],
                        {'192.0.2.1', '203.0.113.2', '127.0.0.1'})
found, read = usage.parse(FIXTURE.splitlines(True), devices)
check('the fixture: every first line counted', read, 13)
check('the fixture: the connections with a device at an end, each once - not the firewall\'s own to the outside',
      sorted(found), ['gre 192.0.2.10 198.51.100.9', 'icmp 192.0.2.10:3194 198.51.100.7:8',
                      'tcp 192.0.2.10:50123 198.51.100.7:443', 'tcp 192.0.2.12:40001 192.0.2.1:22',
                      'tcp 192.0.2.20:40202 127.0.0.1:5140', 'tcp 198.51.100.8:40000 192.0.2.11:80',
                      'tcp 2001:db8:1::10[50000] 2001:db8:ffff::7[443]', 'udp 192.0.2.10:63920 192.0.2.1:53',
                      'udp 2001:db8:1::10[24591] 2001:db8:ffff::53[53]'])
nat = found['tcp 192.0.2.10:50123 198.51.100.7:443']
check('the NAT\'d connection: its two states one count', (sorted(nat['ids']), nat['up'], nat['down']),
      (['2ef2fe6a00000000/44128282', '2ff2fe6a00000000/44128282'], 4109859292, 1501300))
check('a device address is told from the firewall\'s own', [devices(a) for a in ('192.0.2.10', '192.0.2.1', '203.0.113.2',
                                                                                 '198.51.100.7', 'not-an-address')],
      [True, False, False, False, False])

# the first read counts nothing - every connection was there before the count - and the next what each gained
grown = FIXTURE.replace('4109859292:1501300 bytes', '4110859292:1601300 bytes').replace('25000:600000', '26000:700000')
check('no last read: nothing counted', usage.counted(found, {}, None, 1000.0, devices), {})
before = usage.snapshot(found, {})
again, _ = usage.parse(grown.splitlines(True), devices)
moved = usage.counted(again, before, 1000.0, 1060.0, devices)
check('a device that made the connection: what it sent is its upload, what came back its download',
      moved.get('192.0.2.10'), [100000, 1000000])
check('a port forward\'s device: what the sender sent is its download', moved.get('192.0.2.11'), [1000, 100000])
check('nothing for a connection that gained nothing, nor for the firewall', sorted(moved), ['192.0.2.10', '192.0.2.11'])

# ---------------------------------------------------------------- the truth: a known amount, read as the report reads it

T0 = 1764640800                 # 2025-12-02 02:00:00 UTC, on a 5-minute and an hour boundary everywhere
CLIENT = '192.168.1.84'
THERE, BACK = 51832504, 1812036     # IP bytes at the far end and back from it, the lab's of 2026-12-02 (4 connections)
EACH_THERE, EACH_BACK = THERE // 4, BACK // 4


def state(left, arrow, right, there, back, age, ident, where):
    return ('all tcp %s %s %s       ESTABLISHED:ESTABLISHED\n'
            '   [976229318 + 65536] wscale 7  [486608353 + 64640] wscale 8\n'
            '   age %02d:%02d:%02d, expires in 23:59:56, 10:10 pkts, %d:%d bytes, rule 117\n'
            '   id: %016x creatorid: 44128282\n'
            '   origif: %s\n' % (left, arrow, right, age // 3600, age // 60 % 60, age % 60, there, back, ident, where))


def connection(dev, sport, far, there, back, age, ident, lag=0):
    """a routed connection's two states, as an appliance has them: on the bridge as it came in, and on the
    way out - the second's count of what went there lag bytes behind, as the coprocessor's counts reach one
    state before the other"""
    return (state(far, '<-', '%s:%d' % (dev, sport), there, back, age, ident, 'bridge0') +
            state('%s:%d' % (dev, sport), '->', far, max(0, there - lag), back, age, ident + 1, 'igb0'))


def other(at):
    """the rest of the firewall at a read: an older connection of another device, its DNS to the firewall,
    a port forward to a third, the firewall's own query out - and a short connection of the second device"""
    text = ''
    old = at - (T0 - 600)
    text += connection('192.168.1.20', 50500, '198.51.100.50:22', 1000000 + 5000 * (at > T0 + 60),
                       2000000 + 7000 * (at > T0 + 60), old, 0x100)
    if T0 + 40 <= at <= T0 + 130:      # its DNS query to the firewall: begun at T0+40, its state gone at T0+130
        text += ('all udp 192.168.1.1:53 <- 192.168.1.20:63920       MULTIPLE:MULTIPLE\n'
                 '   age 00:%02d:%02d, expires in 00:00:33, 2:2 pkts, 120:300 bytes, rule 112\n'
                 '   id: 0000000000000200 creatorid: 44128282\n   origif: bridge0\n' % divmod(at - (T0 + 40), 60))
    text += ('all tcp 192.168.1.30:80 (203.0.113.2:8080) <- 198.51.100.8:40000       ESTABLISHED:ESTABLISHED\n'
             '   age 00:00:%02d, expires in 23:59:59, 300:420 pkts, %d:%d bytes, rule 130\n'
             '   id: 0000000000000300 creatorid: 44128282\n   origif: igb0\n'
             'all tcp 198.51.100.8:40000 -> 192.168.1.30:80       ESTABLISHED:ESTABLISHED\n'
             '   age 00:00:%02d, expires in 23:59:59, 300:420 pkts, %d:%d bytes, rule 109\n'
             '   id: 0000000000000301 creatorid: 44128282\n   origif: bridge0\n') % (
        (at - T0) % 60, 25000, 600000, (at - T0) % 60, 25000, 600000)
    text += ('all udp 203.0.113.2:40442 -> 198.51.100.53:53       MULTIPLE:SINGLE\n'
             '   age 00:00:39, expires in 09:45:05, 1:1 pkts, 80:162 bytes, rule 107\n'
             '   id: 0000000000000400 creatorid: 44128282\n   origif: igb0\n')
    if T0 + 130 <= at <= T0 + 230:      # began after the read at T0+125, ended at T0+140, its state gone at T0+230
        text += connection('192.168.1.20', 41000, '198.51.100.23:443', 30000, 600000, at - (T0 + 130), 0x500)
    return text


def truth(at):
    """the 4 connections of the client at a read: begun at T0+20, done at T0+100, their states gone at
    T0+190 (OPNsense's 90 s for a closed TCP connection)"""
    if not T0 + 20 <= at <= T0 + 190:
        return ''
    text = ''
    for n in range(4):
        age = at - (T0 + 20)
        if at < T0 + 100:
            there, back, lag = EACH_THERE // 2, EACH_BACK // 2, 1000000
        elif at < T0 + 150 and n == 3:
            there, back, lag = EACH_THERE - 700000, EACH_BACK, 0     # its last hardware counts not in pf yet
        else:
            there, back, lag = EACH_THERE, EACH_BACK, 0
        text += connection(CLIENT, 50100 + n, '198.51.100.23:5219', there, back, age, 0x10 + 2 * n, lag)
    return text


READS = [T0 + 5, T0 + 65, T0 + 125, T0 + 185, T0 + 245, T0 + 305, T0 + 365]
s = settings('bridge0', '', SCHED_LOCAL)
saved_states = usage.pf_states
for at in READS:
    usage.pf_states = lambda at=at: iter((other(at) + truth(at)).splitlines(True))
    last = nr.count_usage(s, now=at)
usage.pf_states = saved_states
check('the reads: the count whole from the first', usage.since(STATE, LAN_NET), T0 + 5)
check('the last read: how many states it read - the older connection\'s 2, the port forward\'s 2, the firewall\'s own 1',
      (last['states'], usage.last_read(STATE).get('states')), (5, 5))

rows = {ip: (d, u) for ip, d, u in nr.top_talkers(s, dt(T0), dt(T0 + 600), 10)}
got = rows.get(CLIENT, (0, 0))
diff = (sum(got) - (THERE + BACK)) * 100.0 / (THERE + BACK)
print('     truth %s B, the report %s B (%+.2f %%): down %s (back %s), up %s (there %s)' % (
    '{:,}'.format(THERE + BACK), '{:,}'.format(sum(got)), diff, '{:,}'.format(got[0]), '{:,}'.format(BACK),
    '{:,}'.format(got[1]), '{:,}'.format(THERE)))
check('THE TRUTH: the client\'s download and upload in the report, to the byte', got, (BACK, THERE))
check('a connection older than the count: what it moved since the first read only', rows.get('192.168.1.20'),
      (7000 + 600000 + 300, 5000 + 30000 + 120))
check('a port forward there before the count, and that moved nothing since: no row', rows.get('192.168.1.30'), None)
check('the firewall\'s own addresses are never a device', [ip for ip in rows if ip in nr.own_addresses()], [])
check('the list in order, the heaviest first', [ip for ip, d, u in nr.top_talkers(s, dt(T0), dt(T0 + 600), 10)],
      [CLIENT, '192.168.1.20'])
check('one device only', nr.top_talkers(s, dt(T0), dt(T0 + 600), 10, only='192.168.1.20'),
      [('192.168.1.20', 607300, 35120)])
check('a period that ends before the transfer counted nothing of it', nr.top_talkers(s, dt(T0 - 600), dt(T0), 10), [])
check('a period after the transfer: nothing of it', nr.top_talkers(s, dt(T0 + 300), dt(T0 + 600), 10), [])

# the port forward was there before the first read: it gained nothing since, so it has no row; one that
# gains is counted for the device as the sender's bytes coming in
before = usage.load_snapshot(usage.paths(STATE)[1])
key = 'tcp 198.51.100.8:40000 192.168.1.30:80'
check('the snapshot keeps the connections for the next read', (key in before['conns'], before['at']), (True, T0 + 365))
usage.pf_states = lambda: iter(other(T0 + 425).replace('25000:600000', '26000:650000').splitlines(True))
nr.count_usage(s, now=T0 + 425)
usage.pf_states = saved_states
check('a port forward\'s device: what the sender sent is its download, what it served its upload',
      {ip: (d, u) for ip, d, u in nr.top_talkers(s, dt(T0 + 300), dt(T0 + 600), 10)}.get('192.168.1.30'),
      (1000, 50000))

# what the report says under the list
t = nr.texts('en_US')
check('the notes: the count began inside the period', nr.usage_notes(s, dt(T0 - 3600), t),
      [t['usage_since'].format(since='⁦%s⁩' % dt(T0 + 5).strftime('%Y-%m-%d %H:%M'))])
check('the notes: none once the count covers the period', nr.usage_notes(s, dt(T0 + 60), t), [])
os.makedirs(nr.XGS_SCRIPTS + '-there', exist_ok=True)
nr.XGS_SCRIPTS += '-there'
check('the notes: "Count hardware traffic in pf" off on an appliance',
      nr.usage_notes(settings('bridge0', '<XGS><general><count_to_pf>0</count_to_pf></general></XGS>'), dt(T0 + 60), t),
      [t['usage_to_pf_off']])
nr.XGS_SCRIPTS = saved_xgs
check('the notes: none where NetFlow gives the list', nr.usage_notes(settings('igb1', NETFLOW_ON), dt(T0 - 3600), t), [])

# the report itself: its Devices section with the client's figure and the note under the list
STUBS = {'vnstat_volume': lambda dev, a, b: {'rx': 0, 'tx': 0, 'ok': False}, 'vnstat_month': lambda dev: (0, 0),
         'gateway_status': lambda: [], 'gateway_events': lambda a, b: {},
         'dns_stats': lambda a, b, n, only=None: {'total': 0, 'blocked': 0, 'top_blocked': [], 'top_clients': [], 'ok': False},
         'web_activity': lambda a, b, n, only=None: {'ok': False, 'slow': False, 'devices': []},
         'suricata_alerts': lambda a, b, n, only=None: {'total': 0, 'severe': 0, 'inbound': 0, 'inbound_severe': 0,
                                                        'out_total': 0, 'out_severe': 0, 'sigs': [], 'srcs': [],
                                                        'out_sigs': [], 'out_hosts': []},
         'crowdsec': lambda a: {'ok': False, 'alerts': 0, 'bans': 0}, 'vpn_report': lambda st, a, b: None,
         'mail_stats': lambda a, b, n: {'ok': False}, 'suricata_apps': lambda a, b, n: {'ok': False},
         'ntopng_apps': lambda st, n: ([], ''), 'update_devices': lambda st, record=True: ({}, [], {}),
         'system_info': lambda st, t: {'version': '26.7', 'uptime': '1 h', 'load': '0', 'temp': 0, 'mem': '?', 'disk': '?',
                                       'disk_pct': 0, 'smart_ok': True, 'smart': '', 'backup_ts': 1, 'backup': 'x',
                                       'tunnels': []}}
saved_stubs = {name: getattr(nr, name) for name in STUBS}
for name, fn in STUBS.items():
    setattr(nr, name, fn)
page = nr.build_report(settings('bridge0'), {'uuid': 'u1', 'description': 'Daily', 'language': 'en_US', 'top_n': '5',
                                             'compare': '0', 'period': 'day', 'sections': 'devices'},
                       dt(T0 - 3600), dt(T0 + 600))[1]
for name, fn in saved_stubs.items():
    setattr(nr, name, fn)
note = t['usage_since'].format(since='⁦%s⁩' % dt(T0 + 5).strftime('%Y-%m-%d %H:%M'))
check('the report: the client with the truth\'s figure, and the note under the list',
      (CLIENT in page, nr.human_bytes(THERE + BACK) in page, nr.esc(note) in page), (True, True, True))
empty = os.path.join(TOP, 'empty')
saved_dir, nr.STATE_DIR = nr.STATE_DIR, empty
check('the notes: nothing counted yet', nr.usage_notes(settings('bridge0'), dt(T0), t), [t['usage_not_yet']])
check('nothing counted yet: an empty list, and no file made', (nr.top_talkers(settings('bridge0'), dt(T0), dt(T0 + 60), 5),
                                                             os.path.exists(empty)), ([], False))
nr.STATE_DIR = saved_dir

# ---------------------------------------------------------------- a pause, a gap

s = settings('igb1', NETFLOW_ON, SCHED_LOCAL)
check('every report on NetFlow: no read, the count paused', (nr.count_usage(s, now=T0 + 485),
                                                             os.path.exists(usage.paths(STATE)[1])), (None, False))
s = settings('bridge0', '', SCHED_LOCAL)
usage.pf_states = lambda: iter(other(T0 + 545).replace('25000:600000', '99000:999000').splitlines(True))
nr.count_usage(s, now=T0 + 545)
check('after a pause: the count whole again from the read that finds it on, nothing counted by that read',
      (usage.since(STATE, LAN_NET), nr.top_talkers(s, dt(T0 + 300), dt(T0 + 900), 10, only='192.168.1.30')),
      (T0 + 545, [('192.168.1.30', 1000, 50000)]))
far = T0 + 545 + usage.GAP + 60
usage.pf_states = lambda: iter(other(far).replace('25000:600000', '199000:1999000').splitlines(True))
nr.count_usage(s, now=far)
usage.pf_states = saved_states
check('after a gap - the firewall off, the scheduler not run - the same',
      (usage.since(STATE, LAN_NET), nr.top_talkers(s, dt(far - 300), dt(far + 300), 10, only='192.168.1.30')),
      (far, []))
try:
    usage.pf_states = lambda: (_ for _ in ()).throw(RuntimeError('pfctl -vvs state ended with -9'))
    nr.count_usage(s, now=far + 60)
    check('a read that could not read pf\'s states fails', False, True)
except RuntimeError:
    check('a read that could not read pf\'s states fails, and keeps the last read for the next',
          usage.load_snapshot(usage.paths(STATE)[1])['at'], far)
usage.pf_states = saved_states

# the counts kept and the connections not (a full disk; the process stopped between the two): the next read must
# not count the same bytes again
usage.pf_states = lambda: iter(other(far + 60).replace('25000:600000', '200000:2009000').splitlines(True))
saved_save = usage.save_snapshot


def no_space(path, data):
    raise OSError(28, 'No space left on device')


usage.save_snapshot = no_space
try:
    nr.count_usage(s, now=far + 60)
    check('a read whose connections could not be kept fails', False, True)
except OSError:
    pass
usage.save_snapshot = saved_save
nr.count_usage(s, now=far + 120)
usage.pf_states = saved_states
check('the counts kept and the connections not: the next read counts nothing again and begins the count anew',
      (nr.top_talkers(s, dt(far - 300), dt(far + 600), 10, only='192.168.1.30'), usage.since(STATE, LAN_NET)),
      ([('192.168.1.30', 1000, 10000)], far + 120))

# each network its own 'since': one counted later - a schedule's Interface added - is whole from its own first read,
# one no longer counted forgets it, and one counted again begins anew
usage.pf_states = lambda: iter(other(far + 180).replace('25000:600000', '200000:2009000').splitlines(True))
both = settings('bridge0', '', SCHED_LOCAL + SCHED_OPT2.replace('<enabled>0</enabled>', '<enabled>1</enabled>'))
nr.count_usage(both, now=far + 180)
check('a network counted later: whole from its own first read, the other\'s count goes on',
      (usage.since(STATE, '192.0.2.0/24'), usage.since(STATE, LAN_NET)), (far + 180, far + 120))
t = nr.texts('en_US')
check('a network counted later: its report says so, the other\'s does not',
      (nr.usage_notes(both.for_interface('opt2'), dt(far), t), nr.usage_notes(both, dt(far + 150), t)),
      ([t['usage_since'].format(since='⁦%s⁩' % dt(far + 180).strftime('%Y-%m-%d %H:%M'))], []))
nr.count_usage(s, now=far + 240)
check('a network no longer counted: its \'since\' gone', usage.since(STATE, '192.0.2.0/24'), None)
nr.count_usage(both, now=far + 300)
usage.pf_states = saved_states
check('a network counted again: whole from that read', usage.since(STATE, '192.0.2.0/24'), far + 300)

# a database file that cannot be read - damaged, or not one - set aside, and the count begins again in a new one
BAD = os.path.join(TOP, 'bad')
os.makedirs(BAD)
with open(usage.paths(BAD)[0], 'wb') as fh:
    fh.write(b'not a database, ' * 512)
usage.save_snapshot(usage.paths(BAD)[1], {'at': far, 'conns': {}})
nets = [ipaddress.ip_network(LAN_NET)]
try:
    usage.read(nets, (), BAD, now=far + 60, lines=[])
    check('a damaged database: the read fails', 'no error', 'an error')
except RuntimeError as exc:
    check('a damaged database: the read fails and says it was set aside; the connections forgotten',
          ('set aside as usage.db.bad' in str(exc), sorted(os.listdir(BAD))), (True, ['usage.db.bad']))
usage.read(nets, (), BAD, now=far + 120, lines=[])
check('a damaged database: the next read counts in a new one, whole from there',
      (usage.since(BAD, LAN_NET), usage.last_read(BAD).get('last')), (far + 120, far + 120))
JOURNAL = os.path.join(TOP, 'journal')
os.makedirs(JOURNAL)
for name in ('usage.db', 'usage.db-journal'):
    open(os.path.join(JOURNAL, name), 'wb').close()
usage.set_aside(usage.paths(JOURNAL)[0])
check('a damaged database set aside with its journal, which a new file must never be given',
      sorted(os.listdir(JOURNAL)), ['usage.db.bad', 'usage.db.bad-journal'])
check('a busy database is not damaged', (usage.damaged(usage.sqlite3.OperationalError('database is locked')),
                                         usage.damaged(usage.sqlite3.DatabaseError('file is not a database'))),
      (False, True))

# pfctl itself, stood in for by sh: its lines as they come; its failure, and a read that takes too long, an error
saved_pfctl = usage.PFCTL
usage.PFCTL = ['sh', '-c', 'printf "all tcp 198.51.100.7:443 <- 192.168.1.20:50123       X:Y\\n   id: 01 creatorid: 02\\n"']
check('pfctl\'s lines as they come', list(usage.pf_states()),
      ['all tcp 198.51.100.7:443 <- 192.168.1.20:50123       X:Y\n', '   id: 01 creatorid: 02\n'])
for name, command, timeout in (('pfctl failing', 'printf "all tcp\\n"; exit 1', 5), ('pfctl too slow', 'sleep 5', 1)):
    usage.PFCTL = ['sh', '-c', command]
    try:
        list(usage.pf_states(timeout=timeout))
        check('%s: an error' % name, 'no error', 'an error')
    except RuntimeError as exc:
        check('%s: an error' % name, str(exc).startswith('pfctl -vvs state ended with'), True)
usage.PFCTL = saved_pfctl

# ---------------------------------------------------------------- the rows kept: 5 minutes, then hours of the firewall's clock

if hasattr(time, 'tzset'):
    saved_tz = os.environ.get('TZ')
    for zone, off in (('UTC', 0), ('Asia/Kolkata', 1800), ('Asia/Kathmandu', 2700)):
        os.environ['TZ'] = zone
        time.tzset()
        folder = os.path.join(TOP, 'tidy-%s' % zone.replace('/', '-'))
        os.makedirs(folder)
        db = usage.connect(usage.paths(folder)[0])
        now = T0 + 10 * 86400
        base = T0 + 5 * 86400                 # old enough to be merged
        with db:
            for k in range(36):               # three hours of 5-minute rows, two devices
                usage.add(db, base + k * 300, {'192.168.1.20': [k, 2 * k], '192.168.1.30': [1, 1]})
            usage.add(db, now - 600, {'192.168.1.20': [5, 5]})                  # recent: stays as it is
            usage.add(db, now - 70 * 86400, {'192.168.1.20': [9, 9]})           # past KEEP_DAYS: goes
            usage.tidy(db, now)
        at = [a for (a,) in db.execute('SELECT DISTINCT at FROM usage ORDER BY at')]
        sums = db.execute("SELECT SUM(down), SUM(up) FROM usage WHERE address = '192.168.1.20' AND at < ?",
                          (now - 86400,)).fetchone()
        db.close()
        check('tidy (%s): the old rows merged into the hours of the clock, not one byte lost' % zone,
              (usage.local_offset(now), all((a + off) % 3600 == 0 for a in at[:-1]), at[-1], sums),
              (off, True, now - 600, (sum(range(36)), 2 * sum(range(36)))))
        if zone == 'UTC':
            # hours 66/132, 210/420 and 354/708, and the recent 5/5: a week's report whose time is half past
            # takes half of the hour it begins in, not none of it
            check('a period that begins half way through an hour row: half of that hour counted',
                  usage.totals(base + 1800, now, folder), {'192.168.1.20': [33 + 210 + 354 + 5, 66 + 420 + 708 + 5],
                                                           '192.168.1.30': [6 + 12 + 12, 6 + 12 + 12]})
    if saved_tz is None:
        os.environ.pop('TZ', None)
    else:
        os.environ['TZ'] = saved_tz
    time.tzset()

# the 5 minutes a report's time falls in, as reads fill them: what they hold so far is shared by the time read
EDGE = os.path.join(TOP, 'edge')
os.makedirs(EDGE)
db = usage.connect(usage.paths(EDGE)[0])
with db:
    usage.add(db, T0, {'192.168.1.20': [1000, 3000]})
    usage.set_meta(db, 'last', T0 + 120)
db.close()
check('a report whose time falls 1 minute into 5 the reads have filled for 2: half of what they hold',
      usage.totals(T0 - 300, T0 + 60, EDGE), {'192.168.1.20': [500, 1500]})
db = usage.connect(usage.paths(EDGE)[0])
with db:
    usage.set_meta(db, 'last', T0 + 900)
db.close()
check('the next report, once the 5 minutes are past: the 4 of them after its start',
      usage.totals(T0 + 60, T0 + 900, EDGE), {'192.168.1.20': [800, 2400]})
check('a period on the row\'s edges takes it whole, or none of it',
      (usage.totals(T0, T0 + 300, EDGE), usage.totals(T0 + 300, T0 + 600, EDGE)), ({'192.168.1.20': [1000, 3000]}, {}))

# ---------------------------------------------------------------- plain OPNsense: NetFlow, as before

ASKED = []
FLOWS = ('[{"src_addr": "192.168.1.50", "direction": "out", "total": 1000},'
         ' {"src_addr": "192.168.1.50", "direction": "in", "total": 300},'
         ' {"src_addr": "192.168.1.1", "direction": "in", "total": 99},'
         ' {"src_addr": "198.51.100.7", "direction": "out", "total": 77}]')


def netflow_run(cmd, timeout=60):
    ASKED.append(cmd)
    return FLOWS if 'get_top_usage.py' in cmd else ''


nr.run = netflow_run
check('NetFlow: "out" is what the device downloaded, "in" what it sent; the firewall and the outside left out',
      nr.top_talkers(settings('igb1', NETFLOW_ON), dt(T0), dt(T0 + 600), 10), [('192.168.1.50', 1000, 300)])
check('NetFlow: asked for the local interface', '--filter if=igb1' in ASKED[-1], True)
FLOWS = 'not json'
check('NetFlow: an answer that is not JSON gives an empty list', nr.top_talkers(settings('igb1', NETFLOW_ON), dt(T0),
                                                                                  dt(T0 + 600), 10), [])

# ---------------------------------------------------------------- the scheduler: the count first, under a lock of its own

import fcntl  # noqa: E402

ORDER, LOGGED = [], []
fake_alerts = types.ModuleType('alerts')
fake_alerts.State = lambda: None
fake_alerts.run_collectors = lambda settings, state, now: ORDER.append('collectors')
sys.modules['alerts'] = fake_alerts
nr.LOCK_FILE = os.path.join(TOP, 'netreport.lock')
nr.USAGE_LOCK = os.path.join(TOP, 'netreport-usage.lock')
nr.STATE_FILE = os.path.join(STATE, 'state.json')
nr.update_devices = lambda settings: ({}, [], {})
nr.log = LOGGED.append
saved_count = nr.count_usage
nr.count_usage = lambda settings, now=None: ORDER.append('count')
settings('bridge0')
nr.scheduler()
check('scheduler: the collectors, then the count, before the reports', ORDER, ['collectors', 'count'])
del ORDER[:]
with open(nr.LOCK_FILE, 'w') as held:
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    nr.scheduler()
check('scheduler: a run still building its reports holds the next minute\'s collectors back, not its count', ORDER,
      ['count'])
del ORDER[:]
with open(nr.USAGE_LOCK, 'w') as held:
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    nr.scheduler()
check('scheduler: a count still running is not run again beside it; the rest runs', ORDER, ['collectors'])
del ORDER[:]


def failing(settings, now=None):
    raise RuntimeError('pfctl -vvs state ended with 1')


nr.count_usage = failing
nr.scheduler()
check('scheduler: a count that fails is logged, and the rest runs', (LOGGED, ORDER),
      (['device usage count failed: pfctl -vvs state ended with 1'], ['collectors']))
del ORDER[:]
nr.count_usage = lambda settings, now=None: ORDER.append('count')
with open(nr.CONFIG, 'w') as fh:
    fh.write((CONFIG % ('bridge0', '', '')).replace('<enabled>1</enabled>', '<enabled>0</enabled>'))
had = os.path.exists(usage.paths(STATE)[1])
nr.scheduler()
check('scheduler: the plugin off, nothing counted, and the count paused - it begins again once on',
      (ORDER, had, os.path.exists(usage.paths(STATE)[1])), ([], True, False))
nr.count_usage = saved_count
del sys.modules['alerts']

# ---------------------------------------------------------------- a busy firewall

lines = []
for i in range(50000):
    far, dev = '198.51.100.%d' % (i % 250 + 1), '192.168.1.%d' % (i % 200 + 20)
    for head in ('all tcp %s:443 <- %s:%d       ESTABLISHED:ESTABLISHED' % (far, dev, 1024 + i),
                 'all tcp 203.0.113.2:%d (%s:%d) -> %s:443       ESTABLISHED:ESTABLISHED' % (1024 + i, dev, 1024 + i, far)):
        lines += [head + '\n', '   [1000 + 65535] wscale 7  [2000 + 65535] wscale 7\n',
                  '   age 00:01:00, expires in 23:59:00, 10:20 pkts, %d:%d bytes, rule 12\n' % (i, 2 * i),
                  '   id: %016x creatorid: 1a2b3c4d\n' % (2 * i + head.count('->')), '   origif: igb1\n']
began = time.monotonic()
found, read = usage.parse(lines, usage.Devices([ipaddress.ip_network('192.168.1.0/24')], {'192.168.1.1'}))
took = time.monotonic() - began
check('100,000 states of 200 devices: every first line counted, each connection once',
      (read, len(found), all(len(c['ids']) == 2 for c in found.values())), (100000, 50000, True))
print('     (read in %.2f s here)' % took)

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
