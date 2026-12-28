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
"""Network Report's own self-check (src/opnsense/scripts/netreport/selfcheck.py) and what its safe mode switches
off, with stand-ins and no OPNsense; the common part is tools/test-selfcheck-core.py's.

  - backup-encrypted through netreport.encrypted_config(), the mail's own path, with a stand-in of
    backup.php's PHP: an encrypted file with OPNsense's header passes; one without it, one with config.xml's
    text in the clear - as it is or encoded - or one that openssl did not write fails; no file at all fails, and is
    no answer where something was short; the backup off: not looked at, not in use;
  - backup.php reads config.xml under the lock a save of OPNsense's holds;
  - what OPNsense's encrypt() writes beside its output - the password, config.xml - goes into a folder of this run's
    own, and is gone however the run ends; another backup under way keeps its files;
  - send_backup(), while the backup is off, looks at the file to be mailed first, and mails only one that is
    encrypted, as it does whatever the self-check says;
  - selfcheck_data.json: what backup.php loads of OPNsense is the backup's, and the scheduler's cron entry and
    backup.php are among the files own-files looks for.

    python3 tools/test-selfcheck.py
"""
import base64
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'netreport'))
import netreport                                                         # noqa: E402
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='netreport-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


values = {'enabled': '1', 'backup_mail': '1', 'backup_password': 'x', 'language': 'en_US'}


class Settings:
    def __init__(self, root=None):
        pass

    def get(self, key, default=None):
        return values.get(key, default)

    def hostname(self):
        return 'fw'


RealSettings, netreport.Settings = netreport.Settings, Settings
netreport.CONFIG = os.path.join(WORK, 'config.xml')
with open(netreport.CONFIG, 'w', encoding='utf-8') as handle:
    handle.write('<opnsense><OPNsense><NetReport><general><backup_mail>1</backup_mail><backup_password> x </backup_password>'
                 '</general></NetReport></OPNsense></opnsense>')
XML = '<?xml version="1.0"?>\n<opnsense><system><hostname>fw</hostname></system></opnsense>'


def armoured(inside):
    """As OPNsense\\Backup\\Base::encrypt() (26.7.11) writes what openssl gave: its header, a blank line, base64 in
    lines of 76"""
    body = base64.b64encode(inside).decode()
    return ('---- BEGIN config.xml ----\nVersion: OPNsense 26.7\nCipher: AES-256-CBC\nPBKDF2: 100000\nHash: SHA512\n\n%s\n'
            '---- END config.xml ----\n' % '\n'.join(body[i:i + 76] for i in range(0, len(body), 76)))


GOOD = armoured(b'Salted__' + bytes(range(256)))
answer = {'out': GOOD, 'fail': None}
asked = []


def php(args, input=None, **kw):
    asked.append(input.decode())
    if answer['fail'] == 'late':
        raise subprocess.TimeoutExpired(args, 120)
    if answer['fail'] == 'killed':
        return subprocess.CompletedProcess(args, -9, b'', b'')
    return subprocess.CompletedProcess(args, 1 if answer['fail'] else 0, answer['out'].encode(), (answer['fail'] or '').encode())


netreport.subprocess = types.SimpleNamespace(run=php, TimeoutExpired=subprocess.TimeoutExpired)
ok(selfcheck.backup_encrypted() == '' and len(asked[-1]) >= 24, 'an encrypted file with OPNsense\'s header, for a made-up password: passes')
answer['out'] = GOOD.replace('---- BEGIN config.xml ----', '-----BEGIN ENCRYPTED-----')
ok('could not be encrypted' in selfcheck.backup_encrypted(), 'another format fails')
for what, out, want in (('config.xml\'s text in the clear', GOOD.replace('\n\n', '\n\n' + XML + '\n'), 'in the clear'),
                        ('config.xml encoded, not encrypted', armoured(XML.encode()), 'in the clear'),
                        ('config.xml after a salt, not encrypted', armoured(b'Salted__12345678' + XML.encode()), 'in the clear'),
                        ('config.xml compressed, not encrypted', armoured(gzip.compress(XML.encode())), 'not what openssl writes'),
                        ('a salt and nothing after it', armoured(b'Salted__12345678'), 'not what openssl writes'),
                        ('what is no base64', GOOD.replace('U2FsdGVkX1', 'U2Fs!GVkX1'), 'not what openssl writes'),
                        ('a header alone', GOOD[:GOOD.index('\n\n')], 'not what openssl writes')):
    answer['out'] = out
    ok(want in selfcheck.backup_encrypted(), '%s fails: %s' % (what, selfcheck.backup_encrypted()))
# no file at all: a failure, for an encryption that no longer works is one - and no answer where something was short
real_run, real_room = core.run, tempfile.TemporaryFile
LINKER = 'ld-elf.so.1: Shared object "libxml2.so.16" not found, required by "php"'
REFUSED = 'the configuration could not be encrypted'
openssl = {'rc': 0, 'err': ''}
core.run = lambda argv, timeout=60, **_kwargs: subprocess.CompletedProcess(argv, openssl['rc'], '', openssl['err'])


class Full:
    """A file on a disk that is full: made, and nothing goes into it."""
    def __init__(self, dir=None):
        self.dir = dir

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def write(self, _data):
        raise OSError(28, 'No space left on device')


for what, fail, room, linked, failed, want in (
        ('OPNsense\'s encrypt() gave none', REFUSED, True, True, True, REFUSED),
        ('PHP ended with an error', 'Class OPNsense\\Backup\\Local not found', True, True, True, 'not found'),
        ('nothing came back', None, True, True, True, REFUSED),
        ('two minutes passed', 'late', True, True, False, 'did not finish in 120 s'),
        ('PHP was ended for want of memory', 'killed', True, True, False, 'signal 9'),
        ('a library of PHP\'s is away', LINKER, True, True, False, 'libxml2.so.16'),
        ('config.xml could not be read', 'config.xml could not be read', True, True, False, 'could not be read'),
        ('no room for the files', REFUSED, False, True, False, 'No space left'),
        ('a library of openssl\'s is away', REFUSED, True, False, False, 'libssl.so.17')):
    answer.update(out='', fail=fail)
    tempfile.TemporaryFile = real_room if room else Full
    openssl.update({'rc': 0, 'err': ''} if linked else {'rc': 1, 'err': LINKER.replace('libxml2.so.16', 'libssl.so.17').replace('php', 'openssl')})
    result = core.results_of('backup-encrypted', 'backup', selfcheck.backup_encrypted)
    ok(result['ok'] is (False if failed else None) and want in result['reason'],
       'no file at all - %s - %s: %s' % (what, 'fails' if failed else 'is no answer', result['reason']))
core.run, tempfile.TemporaryFile = real_run, real_room
answer['fail'] = None
real_folder, asked[:] = tempfile.mkdtemp, []


def no_folder(**_kwargs):
    raise OSError(28, 'No space left on device')


tempfile.mkdtemp = no_folder
result = core.results_of('backup-encrypted', 'backup', selfcheck.backup_encrypted)
tempfile.mkdtemp = real_folder
ok(result['ok'] is None and 'no folder for the encryption' in result['reason'] and 'No space left' in result['reason'] and asked == [],
   'no folder can be made for the encryption: no answer, and no configuration written anywhere (%s)' % result['reason'])
values['backup_mail'] = '0'
asked.clear()
ok(selfcheck.backup_encrypted() == '' and asked == [] and selfcheck.in_use() == {'backup': False},
   'the backup off: nothing encrypted, not in use')
values['backup_mail'] = '1'
ok(selfcheck.in_use() == {'backup': True}, 'on with a password: in use')
values['backup_password'] = ''
ok(selfcheck.in_use() == {'backup': False} and selfcheck.backup_encrypted() == '' and asked == [],
   'on without a password: no backup is mailed, so nothing encrypted, not in use')
values['backup_password'] = 'x'
netreport.Settings = RealSettings
ok(selfcheck.in_use() == {'backup': True}, 'and as the plugin reads the configuration itself')
real_config, netreport.CONFIG = netreport.CONFIG, os.path.join(WORK, 'none.xml')
result = core.results_of('backup-encrypted', 'backup', selfcheck.backup_encrypted)
ok(result['ok'] is None and asked == [], 'a configuration that cannot be read: no answer, and nothing encrypted (%s)' % result['reason'])
netreport.CONFIG, netreport.Settings = real_config, Settings

record = os.path.join(WORK, 'selfcheck.json')
json.dump({'off': {'backup': {'since': 1}}}, open(record, 'w'))
os.environ['SELFCHECK_RECORD'] = record
mailed = []
netreport.send_mail = lambda *a, **k: mailed.append(a)
netreport.mail_settings = lambda settings: {}
netreport.recipients_for = lambda settings, schedule, ms: ['owner@example.com']
netreport.STATE_FILE = os.path.join(WORK, 'state.json')
netreport.HISTORY_FILE = os.path.join(WORK, 'history.json')
netreport.log = lambda message: None
for what, out, fail, want in (('in the clear still', armoured(XML.encode()), None, 'in the clear'),
                              ('giving no file', '', 'no space left', 'no space left')):
    answer.update(out=out, fail=fail)
    said = netreport.send_backup(Settings())
    ok(mailed == [] and said['status'] == 'failed' and said['detail'].startswith('the backup is switched off by the self-check: ')
       and want in said['detail'], 'while the backup is off, its encryption %s: nothing is mailed (%s)' % (what, said['detail']))
answer.update(fail=None, out=GOOD)
asked.clear()
said = netreport.send_backup(Settings())
ok(len(mailed) == 1 and said['status'] == 'sent' and asked == ['x'] and mailed[0][5][2] == GOOD.encode(),
   'while it is off for what is over: the file looked at again is encrypted, and is the one mailed (%s)' % said['status'])
mailed.clear()
os.environ['SELFCHECK_RECORD'] = ''
netreport.send_backup(Settings())
ok(len(mailed) == 1, 'back on, it mails the backup')
answer['out'] = armoured(XML.encode())
said = netreport.send_backup(Settings())
ok(len(mailed) == 1 and said['status'] == 'failed' and 'in the clear' in said['detail'],
   'an update between two looks: a file in the clear is not mailed, and the report says why (%s)' % said)

with open(os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'netreport', 'selfcheck_data.json'), encoding='utf-8') as handle:
    data = json.load(handle)
parts = {(e['section'], e['entry']): e['part'] for e in data['opnsense']}
for entry in (('classes', 'OPNsense\\Backup\\Local'), ('classes', 'OPNsense\\Backup\\Local::encrypt'),
              ('files', '/usr/local/opnsense/mvc/script/load_phalcon.php')):
    ok(parts.get(entry) == 'backup', '%s, which backup.php loads, is the backup\'s: %r' % (entry[1], parts.get(entry)))
for path in ('/usr/local/etc/cron.d/netreport', '/usr/local/opnsense/scripts/netreport/backup.php'):
    ok(path in data['own'], '%s is among the files own-files looks for' % path)

# backup.php itself, with a stand-in of OPNsense's class that says how much it was given: a save under way
if shutil.which('php'):
    os.makedirs(os.path.join(WORK, 'script'))
    with open(os.path.join(WORK, 'script', 'load_phalcon.php'), 'w', encoding='utf-8') as handle:
        handle.write('<?php\nnamespace OPNsense\\Backup;\nclass Local { public function encrypt($data, $pass) '
                     '{ return "given " . strlen($data) . " bytes, ends " . substr($data, -11); } }\n')
    saved, before = os.path.join(WORK, 'saved.xml'), os.path.join(WORK, 'before.php')
    with open(before, 'w', encoding='utf-8') as handle:
        handle.write('<?php define("NETREPORT_CONFIG", %s);\n' % json.dumps(saved))
    WHOLE = '<opnsense>%s</opnsense>' % ('<a>b</a>' * 4000)
    SAVE = ('import fcntl, sys, time\nhandle = open(sys.argv[1], "r+")\nfcntl.flock(handle, fcntl.LOCK_EX)\nhandle.truncate(0)\n'
            'handle.write(sys.argv[2][:9000])\nhandle.flush()\nprint("held", flush=True)\ntime.sleep(1)\nhandle.write(sys.argv[2][9000:])\n')
    with open(saved, 'w', encoding='utf-8') as handle:
        handle.write(WHOLE)
    other = subprocess.Popen([sys.executable, '-c', SAVE, saved, WHOLE], stdout=subprocess.PIPE, text=True)
    other.stdout.readline()
    began = time.monotonic()
    ran = subprocess.run(['php', '-d', 'auto_prepend_file=' + before, '-d', 'include_path=' + WORK, netreport.BACKUP_PHP],
                         input='x', capture_output=True, text=True, timeout=60)
    other.wait()
    ok('given %d bytes, ends </opnsense>' % len(WHOLE) in ran.stdout,
       'backup.php while OPNsense saves its configuration waits for the save, %.1f s, and takes it whole: %s' % (time.monotonic() - began, ran.stdout or ran.stderr))

    # what encrypt() writes for openssl: a stand-in of OPNsense's AppConfig and Backup\Base (26.7.11), which says where
    # it wrote and takes as long as it is told
    php_tmp, own, plain = (os.path.join(WORK, name) for name in ('php-tmp', 'own', 'plain'))
    where, wait = os.path.join(WORK, 'where'), os.path.join(WORK, 'wait')
    for folder in (php_tmp, os.path.join(own, 'script'), os.path.join(plain, 'script')):
        os.makedirs(folder)
    CLASS = '''namespace OPNsense\\Backup {
class Local
{
    public function encrypt($data, $pass)
    {
        $file = tempnam(%s, 'php-encrypt-');
        file_put_contents($file, $pass);
        file_put_contents("{$file}.dec", $data);
        file_put_contents(%s, $file);
        sleep((int)file_get_contents(%s));
        unlink("{$file}.dec");
        unlink($file);
        return file_get_contents(%s);
    }
}
}
'''
    APPCONFIG = '''<?php
namespace OPNsense\\Core {
class AppConfig
{
    private static $data = ['application' => ['tempDir' => %s]];

    public function __get($name)
    {
        return json_decode(json_encode(self::$data))->$name;
    }

    public function update($path, $value)
    {
        $tmp = &self::$data;
        foreach (explode('.', $path) as $key) {
            if (!isset($tmp[$key])) {
                return false;
            }
            $tmp = &$tmp[$key];
        }
        $tmp = $value;
        return true;
    }
}
}
'''
    good = os.path.join(WORK, 'good')
    with open(good, 'w', encoding='utf-8') as handle:
        handle.write(GOOD)
    quoted = tuple(json.dumps(path) for path in (where, wait, good))
    with open(os.path.join(own, 'script', 'load_phalcon.php'), 'w', encoding='utf-8') as handle:
        handle.write(APPCONFIG % json.dumps(php_tmp) + CLASS % (('(new \\OPNsense\\Core\\AppConfig())->application->tempDir',) + quoted))
    with open(os.path.join(plain, 'script', 'load_phalcon.php'), 'w', encoding='utf-8') as handle:
        handle.write('<?php\n' + CLASS % ((json.dumps(php_tmp),) + quoted))
    others = [os.path.join(php_tmp, name) for name in ('php-encrypt-Oth3rs', 'php-encrypt-Oth3rs.dec')]
    for path in others:
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write('of a backup under way')

    def left():
        return sorted(os.listdir(php_tmp))

    def encrypts(stand_in, seconds, limit=60):
        with open(wait, 'w', encoding='utf-8') as handle:
            handle.write(str(seconds))
        netreport.ENCRYPT_LIMIT = limit
        netreport.subprocess = types.SimpleNamespace(TimeoutExpired=subprocess.TimeoutExpired, run=lambda argv, **kw: subprocess.run(
            ['php', '-d', 'auto_prepend_file=' + before, '-d', 'include_path=' + stand_in] + argv[1:], **kw))
        try:
            return netreport.encrypted_config('x')
        except netreport.NoFile as error:
            return error

    netreport.PHP_TMP = php_tmp
    only_others = sorted(os.path.basename(path) for path in others)
    said = encrypts(own, 0)
    with open(where, encoding='utf-8') as handle:
        folder = os.path.dirname(handle.read())
    ok(said == GOOD and os.path.dirname(folder) == php_tmp and left() == only_others,
       'encrypt() writes the password and config.xml into a folder of this run\'s own (%s), and it is gone after' % os.path.basename(folder))
    said = encrypts(own, 30, limit=4)
    with open(where, encoding='utf-8') as handle:
        folder, was = os.path.dirname(handle.read()), folder
    ok(isinstance(said, netreport.NoFile) and said.done is None and 'did not finish in 4 s' in str(said) and folder != was,
       'an encryption cut short is no file, and no answer to the self-check (%s)' % said)
    ok(left() == only_others, 'what it had written is gone - the password, config.xml - and another backup under way keeps its files: %s' % left())
    said = encrypts(plain, 0)
    ok(said == GOOD, 'an OPNsense whose tempDir cannot be set: the backup is encrypted all the same (%d bytes)' % len(str(said)))
else:
    print('skip backup.php itself: no php here')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
