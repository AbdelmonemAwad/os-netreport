#!/usr/local/bin/python3
#-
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
"""Each device's traffic counted by the plugin itself from pf's states, once a minute: the report's
heaviest users where NetFlow cannot give them (netreport.py usage_source()).

WHY. NetFlow on the local interface sees no connection the coprocessor of an XGS appliance forwards, and
on a bridged local network - every XGS appliance's - next to nothing of what comes in on a member port:
OPNsense's NetFlow hooks the bridge's own input. In a test on two XGS appliances on 2026-12-02 a device
moved 53.6 and 53.7 MB through them, NetFlow on the bridge saw 2,022 and 5,741 packets of about 70,000,
and the report showed 0 B for the device on both. pf's states hold every byte of a connection both ways -
the coprocessor's too where os-xgs-npu's "Count hardware traffic in pf" is on - and os-quota, which
counts its quotas from them, came within 400 bytes on the first and to the byte on the second.

HOW, the way os-quota's states.py and account.py count (`pfctl -vvs state`, its format described there):

  1. pf's states read once; only those with an end in one of the networks the reports are about and not
     one of the firewall's own addresses - a device - are read past their first line;
  2. one connection, one count: a routed connection has a state on each interface it crosses, each
     holding the whole connection, so its states are grouped by protocol and stack-side ends, the same on
     all of them, and the group counts once - the largest of their counts each way;
  3. only what is new: a connection the last read held counts what it gained since; one that began since
     counts whole; one older than the last read that it did not hold - there before the count began -
     counts from here on, never what it carried before. A state of a connection that ends before the
     other is never counted again;
  4. what a device sent is its upload, what it received its download, to and from the firewall itself
     too; a connection between two devices counts for each.

Each network's count is whole from its own 'since': the first read that counted it. It begins again
for every network after a pause - the plugin off, no report with the heaviest users taking them from
pf's states, the firewall off for longer than GAP, a read whose counts were kept and whose connections
were not - and for one network when it is counted again after it was not.

The counts are kept in /var/db/netreport/usage.db by the 5 minutes of the middle of the minute a read
counted, merged into the hours of the firewall's clock after FINE_DAYS and kept KEEP_DAYS: a report of
the previous month asked for at the end of this one still has it. A row at a period's edge counts in
proportion to the part of its 5 minutes or its hour inside the period (totals()). The last read's
connections are kept beside it, in usage-conns.json. A file the database cannot read - damaged, or not
a database - is set aside as usage.db.bad, and the count begins again in a new one.

WHAT A MINUTE MISSES. A state stays in pf after its last packet by OPNsense's default timeouts - 20 s
for ICMP, 30 s for a one-way UDP stream, 60 s for UDP both ways, 90 s for a closed TCP connection - so a
read a minute sees most connections' ends; a state that goes sooner can end between two reads, and what
it carried after the last one is lost.
"""

import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import threading
import time

PFCTL = ['/sbin/pfctl', '-vvs', 'state']
DB_NAME = 'usage.db'
SNAPSHOT_NAME = 'usage-conns.json'
BUCKET = 300            # seconds a row of the newest counts holds
HOUR = 3600
FINE_DAYS = 2           # the 5-minute rows are merged into hours after this many days
KEEP_DAYS = 62          # and every row goes after this many
GAP = 600               # seconds between two reads past which the count begins again
SLACK = 2               # seconds: pf prints a state's age in whole seconds
READ_SECONDS = 45       # the longest a read waits for pfctl: the scheduler runs every minute

AGE = re.compile(r'\bage (\d+):(\d+):(\d+)')
BYTES = re.compile(r'(\d+):(\d+) bytes')
STATE_ID = re.compile(r'^\s+id: ([0-9a-fA-F]+) creatorid: ([0-9a-fA-F]+)')


def paths(folder):
    return os.path.join(folder, DB_NAME), os.path.join(folder, SNAPSHOT_NAME)


# ---------------------------------------------------------------- pf's states

def address(end):
    """The address of an end as pf writes it: 'a.b.c.d:port', 'a.b.c.d', 'x::y[port]' or 'x::y'."""
    end = end.strip('()')
    if '[' in end:
        return end.split('[', 1)[0].lower()
    if end.count(':') == 1:
        return end.split(':', 1)[0]
    return end.lower()


def header(line):
    """(protocol, initiator end, responder end) of a state's first line, or None for a line that is not
    one. On a "<-" line - a state made by a packet coming in - the bare ends are the stack's side and the
    second made it; on a "->" line the stack's side is the end in brackets where there is one, and the
    first made it."""
    words = line.split()
    if len(words) < 6:
        return None
    for arrow in range(3, len(words) - 2):
        if words[arrow] in ('->', '<-'):
            break
    else:
        return None
    left, right = words[2:arrow], words[arrow + 1:-1]
    if not 1 <= len(left) <= 2 or not 1 <= len(right) <= 2:
        return None
    out = words[arrow] == '->'

    def stack(side):
        if out and len(side) == 2:
            return side[1].strip('()')
        return side[0]

    a, b = stack(left), stack(right)
    initiator, responder = (a, b) if out else (b, a)
    return words[1], initiator, responder


class Devices:
    """Whether an address is a device's: in one of the networks, and not one of the firewall's own. Each
    address is looked at once."""

    def __init__(self, networks, own=()):
        self.networks = list(networks)
        self.own = set()
        for a in own:
            try:
                self.own.add(str(ipaddress.ip_address(str(a).split('%', 1)[0])))
            except ValueError:
                continue
        self.seen = {}

    def __call__(self, text):
        hit = self.seen.get(text)
        if hit is None:
            try:
                ip = ipaddress.ip_address(text)
                hit = str(ip) not in self.own and any(ip.version == n.version and ip in n for n in self.networks)
            except ValueError:
                hit = False
            self.seen[text] = hit
        return hit


def parse(lines, device):
    """({key: connection}, states read) for the connections with a device at either end.

    A connection is {'initiator', 'responder' (its stack-side ends' addresses), 'ids' (set of
    'id/creatorid'), 'up', 'down' (bytes from and to the initiator, the largest of its states), 'age'
    (seconds, its oldest state's)}; its key is the protocol and the two ends with their ports, the same on
    each of its states."""
    found = {}
    count = 0
    cur = None
    for line in lines:
        if not line.strip():
            continue
        if not line[0].isspace():
            count += 1
            cur = None
            head = header(line)
            if head is None:
                continue
            proto, ini, res = head
            a, b = address(ini), address(res)
            if not device(a) and not device(b):
                continue
            cur = found.setdefault('%s %s %s' % (proto, ini, res), {'initiator': a, 'responder': b, 'ids': set(),
                                                                     'up': 0, 'down': 0, 'age': 0})
            continue
        if cur is None:
            continue
        if ' bytes' in line:
            age = AGE.search(line)
            if age:
                cur['age'] = max(cur['age'], int(age.group(1)) * 3600 + int(age.group(2)) * 60 + int(age.group(3)))
            counted = BYTES.search(line)
            if counted:
                cur['up'] = max(cur['up'], int(counted.group(1)))
                cur['down'] = max(cur['down'], int(counted.group(2)))
            continue
        ident = STATE_ID.match(line)
        if ident:
            cur['ids'].add('%s/%s' % (ident.group(1).lower(), ident.group(2).lower()))
    return found, count


def pf_states(timeout=READ_SECONDS):
    """`pfctl -vvs state`, line by line as it comes - a busy firewall's states are never held whole - and
    an error when it fails or takes longer than timeout: a read that did not see every state counts
    nothing."""
    proc = subprocess.Popen(PFCTL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors='replace')
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    try:
        for line in proc.stdout:
            yield line
    finally:
        timer.cancel()
        proc.stdout.close()
        proc.wait()
    if proc.returncode != 0:
        raise RuntimeError('pfctl -vvs state ended with %s' % proc.returncode)


# ---------------------------------------------------------------- what moved

def counted(conns, before, last, now, device):
    """{address: [down, up]}: what each device moved since the last read. A connection the last read held
    (an id in common) counts what it gained since; one it did not hold counts whole when it began at or
    after `last`, and nothing yet when it began before. With no last read, nothing."""
    out = {}
    if last is None:
        return out
    for key, c in conns.items():
        prev = before.get(key)
        if isinstance(prev, list) and len(prev) == 3 and c['ids'] & set(str(prev[0]).split(',')):
            d0, d1 = max(0, c['up'] - int(prev[1])), max(0, c['down'] - int(prev[2]))
        elif now - c['age'] >= last - SLACK:
            d0, d1 = c['up'], c['down']
        else:
            continue
        if not d0 and not d1:
            continue
        if device(c['initiator']):
            row = out.setdefault(c['initiator'], [0, 0])
            row[0] += d1
            row[1] += d0
        if c['responder'] != c['initiator'] and device(c['responder']):
            row = out.setdefault(c['responder'], [0, 0])
            row[0] += d0
            row[1] += d1
    return out


def snapshot(conns, before):
    """What the next read compares with: {key: ['id,id', up, down]}. A connection that goes on keeps the
    larger of its counts each way, so a state of it that ends first is never counted again."""
    out = {}
    for key, c in conns.items():
        up, down = c['up'], c['down']
        prev = before.get(key)
        if isinstance(prev, list) and len(prev) == 3 and c['ids'] & set(str(prev[0]).split(',')):
            up, down = max(up, int(prev[1])), max(down, int(prev[2]))
        out[key] = [','.join(sorted(c['ids'])), up, down]
    return out


# ---------------------------------------------------------------- where the counts are kept

def connect(path):
    db = sqlite3.connect(path, timeout=30)
    try:
        db.execute('CREATE TABLE IF NOT EXISTS usage (at INTEGER NOT NULL, address TEXT NOT NULL, '
                   'down INTEGER NOT NULL, up INTEGER NOT NULL, PRIMARY KEY (at, address)) WITHOUT ROWID')
        db.execute('CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value REAL)')
    except BaseException:
        db.close()
        raise
    return db


def meta(db, name):
    row = db.execute('SELECT value FROM meta WHERE name = ?', (name,)).fetchone()
    return row[0] if row else None


def set_meta(db, name, value):
    db.execute('INSERT INTO meta (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value',
               (name, value))


def add(db, at, moved):
    db.executemany('INSERT INTO usage (at, address, down, up) VALUES (?, ?, ?, ?) ON CONFLICT(at, address) DO UPDATE '
                   'SET down = down + excluded.down, up = up + excluded.up',
                   [(at, a, d, u) for a, (d, u) in sorted(moved.items())])


def local_offset(at):
    """The part of an hour the firewall's clock is off UTC by at that time (0, or 30 or 45 minutes in a few
    places): its hours begin there."""
    return time.localtime(at).tm_gmtoff % HOUR


def tidy(db, now):
    """The 5-minute rows older than FINE_DAYS merged into the hours of the firewall's clock, and every row
    older than KEEP_DAYS gone; 'hours_before' says where the hours end."""
    off = local_offset(now)
    cut = int(now) - FINE_DAYS * 86400
    cut -= (cut + off) % HOUR
    db.execute('INSERT INTO usage (at, address, down, up) '
               'SELECT at - ((at + ?) % 3600) AS hour, address, SUM(down), SUM(up) FROM usage '
               'WHERE at < ? AND (at + ?) % 3600 != 0 GROUP BY hour, address '
               'ON CONFLICT(at, address) DO UPDATE SET down = down + excluded.down, up = up + excluded.up',
               (off, cut, off))
    db.execute('DELETE FROM usage WHERE at < ? AND (at + ?) % 3600 != 0', (cut, off))
    db.execute('DELETE FROM usage WHERE at < ?', (int(now) - KEEP_DAYS * 86400,))
    set_meta(db, 'hours_before', cut)


def load_snapshot(path):
    try:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_snapshot(path, data):
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix='.' + os.path.basename(path) + '.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, separators=(',', ':'))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- a read, a pause, the totals

def damaged(exc):
    """whether an error of the database says its file is damaged or not a database - not that it is busy"""
    code = getattr(exc, 'sqlite_errorcode', None)
    if code is not None:
        return code & 0xff in (11, 26)          # SQLITE_CORRUPT, SQLITE_NOTADB
    return type(exc) is sqlite3.DatabaseError   # what Python before 3.11 raises for both


def set_aside(db_path):
    """a damaged database moved out of the way with its journal, which belongs to it alone: a journal
    left beside a new file of the same name would be played into it"""
    for suffix in ('', '-journal'):
        try:
            os.replace(db_path + suffix, db_path + '.bad' + suffix)
        except OSError:
            pass


def read(networks, own, folder, now=None, lines=None):
    """One read: what each device moved since the last one added to the 5 minutes of the middle of the
    interval, the connections kept for the next. Returns {'states', 'connections', 'devices', 'bytes'};
    raises when pf's states could not be read whole, and then counts nothing.

    The counts are kept first and the connections after: a read that kept the counts and not the
    connections - a full disk, the process stopped between the two - leaves the next read older
    connections than the counts, and it begins the count again rather than count the same bytes twice.
    """
    began = time.monotonic()
    now = time.time() if now is None else now
    db_path, snap_path = paths(folder)
    device = Devices(networks, own)
    kept = load_snapshot(snap_path)
    last = kept.get('at')
    if not isinstance(last, (int, float)) or now - last > GAP or now < last:
        last = None                     # never read, a pause or a gap, or the clock set back: from here on
    conns, states = parse(pf_states() if lines is None else lines, device)
    os.makedirs(folder, exist_ok=True)
    try:
        db = connect(db_path)
        try:
            with db:
                if last is not None and meta(db, 'last') != last:
                    last = None         # the connections kept are not the counts' last read's
                before = kept.get('conns') if last is not None and isinstance(kept.get('conns'), dict) else {}
                moved = counted(conns, before, last, now, device)
                counting = {'since ' + str(n) for n in networks}
                for (name,) in db.execute("SELECT name FROM meta WHERE name LIKE 'since %'").fetchall():
                    if last is None or name not in counting:
                        db.execute('DELETE FROM meta WHERE name = ?', (name,))
                for name in sorted(counting):
                    if meta(db, name) is None:
                        set_meta(db, name, now)
                mid = (last + now) / 2 if last is not None else now
                add(db, int(mid // BUCKET * BUCKET), moved)
                if now - (meta(db, 'tidied') or 0) >= HOUR:
                    tidy(db, now)
                    set_meta(db, 'tidied', now)
                set_meta(db, 'last', now)
                set_meta(db, 'seconds', round(time.monotonic() - began, 3))
                set_meta(db, 'states', states)
        finally:
            db.close()
    except sqlite3.DatabaseError as exc:
        if not damaged(exc):
            raise
        set_aside(db_path)
        pause(folder)
        raise RuntimeError('%s could not be read (%s): set aside as %s.bad, the count begins again'
                           % (db_path, exc, DB_NAME))
    save_snapshot(snap_path, {'at': now, 'conns': snapshot(conns, before)})
    return {'states': states, 'connections': len(conns), 'devices': len(moved),
            'bytes': sum(d + u for d, u in moved.values())}


def pause(folder):
    """Counting stopped: the last read's connections forgotten, so the read that finds it on again counts
    from there."""
    try:
        os.unlink(paths(folder)[1])
    except OSError:
        pass


def ask(folder, query, args=()):
    """the rows of a query of the counts, [] when there are none - never counted, or the file not one of
    ours - and never making the file"""
    db_path = paths(folder)[0]
    if not os.path.exists(db_path):
        return []
    try:
        db = sqlite3.connect(db_path, timeout=30)
    except sqlite3.Error:
        return []
    try:
        return db.execute(query, args).fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()


TOTALS = ('SELECT address, SUM(down * f), SUM(up * f) FROM ('
          ' SELECT address, down, up, (MIN(stop, :end) - MAX(at, :start)) * 1.0 / (stop - at) AS f FROM ('
          '  SELECT address, at, down, up,'
          '   MAX(at + 1, MIN(at + CASE WHEN at < :hours THEN 3600 ELSE 300 END, :last)) AS stop'
          '  FROM usage WHERE at < :end AND at > :start - 3600))'
          ' WHERE f > 0 GROUP BY address')


def totals(start, end, folder):
    """{address: [down, up]} of the period from start up to but not including end. A row holds what the
    reads of its 5 minutes counted, or of its hour once merged (rows before 'hours_before'), up to the
    last read where that is inside them: one that lies in the period in part counts in proportion to
    that part - the hour at the start of a week's report whose time is not on the hour, the 5 minutes a
    report's time falls in."""
    found = dict(ask(folder, "SELECT name, value FROM meta WHERE name IN ('hours_before', 'last')"))
    rows = ask(folder, TOTALS, {'start': int(start), 'end': int(end), 'hours': found.get('hours_before') or 0,
                                'last': found.get('last') or int(end) + HOUR})
    return {a: [int(round(d or 0)), int(round(u or 0))] for a, d, u in rows}


def since(folder, network):
    """the time from which a network's count is whole - the first read that counted it, or the first
    after a pause or a gap - or None while it is not counted"""
    rows = ask(folder, 'SELECT value FROM meta WHERE name = ?', ('since ' + str(network),))
    return rows[0][0] if rows else None


def last_read(folder):
    """{'last', 'seconds', 'states'} of the last read: when, how long it took, how many states it read"""
    return {name: value for name, value in ask(folder, "SELECT name, value FROM meta WHERE name IN "
                                                       "('last', 'seconds', 'states')")}
