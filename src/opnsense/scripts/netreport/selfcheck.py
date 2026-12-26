#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-netreport (https://github.com/AbdelmonemAwad/os-netreport). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""Network Report's self-check: what is its own. The common part - when it runs, the contract read on this
firewall, the safe mode, the record - is selfcheck_core.py, written here by os-xgs-npu's
tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "backup": the weekly mail of config.xml, encrypted with the backup password by OPNsense's own backup
encryption (OPNsense\\Backup\\Local::encrypt(), through backup.php), so that System: Configuration: Backups
restores it. Every password, key and secret of the firewall is in that file: an OPNsense whose encryption
changed - another format, or one that let the text through - must not be the reason it leaves in the clear.
Off, a backup is mailed only where the encryption, looked at again on the file to be mailed, is as it should be
(netreport.send_backup()); where it is not the history says why. The reports and the alerts go on.

ITS CHECKS, beside the common ones:
  backup-encrypted   while the backup is on, netreport.encrypted_config() - the mail's own path, which looks at
                     what it gives each time - for a password made up at the check: the header OPNsense's backup
                     page reads, under it what openssl writes for a password, and none of config.xml's text in the
                     clear, encoded or not. Where it gives no file at all nothing could leave, and what it needs is
                     looked at (short_of()): no answer where that was short - time, room, a library, config.xml being
                     read - and a failure where it was not, as an encryption that no longer works is
  opnsense-backup    the common check of contract.json, for what backup.php loads: OPNsense\\Backup\\Local and
                     its encrypt(), and script/load_phalcon.php - looked at whether the backup is on or not, so
                     that a backup turned on later finds it already off
and the common own-files looks at the scheduler's cron entry (cron.d/netreport), which sends the reports, the
alerts and the backup, and at backup.php: a warning, as nothing of them can be switched off.

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

netreport = core.own('netreport')
TEMP = ('/var/lib/php/tmp', '/tmp')         # in one of them OPNsense's encrypt() writes config.xml, twice
OPENSSL = '/usr/local/bin/openssl'
UNREAD = 'config.xml could not be read'     # backup.php's own words


def short_of(error):
    """What was short where the encryption gave no file (netreport.NoFile), '' where nothing was: its PHP not ended in
    time, ended by a signal or not started for want of a library; config.xml not read; no room for the files."""
    done = error.done
    said = done.stderr.decode('utf-8', 'replace') if done else ''
    if done is None or UNREAD in said:
        return str(error)
    if done.returncode < 0:
        return 'PHP was ended by signal %d' % -done.returncode
    refused = core.NOT_STARTED.search(said)
    if refused:
        return refused.group(0)
    for folder in filter(os.path.isdir, TEMP):
        try:
            with tempfile.TemporaryFile(dir=folder) as handle:
                handle.write(os.urandom(2 * os.path.getsize(netreport.CONFIG) + 65536))
        except OSError as e:
            return '%s: %s' % (folder, e.strerror or e)
    core.look([OPENSSL, 'version'])         # Unlooked itself, where it is not started
    return ''


@core.check('backup-encrypted', 'backup')
def backup_encrypted():
    if not in_use().get('backup'):
        return ''
    try:
        netreport.encrypted_config(secrets.token_urlsafe(24))
    except netreport.NotEncrypted as e:
        return 'OPNsense\'s encryption of the backup: %s' % e
    except netreport.NoFile as e:
        short = short_of(e)
        if short:
            raise core.Unlooked('OPNsense\'s encryption of the backup gave no file: %s' % short) from e
        return 'OPNsense\'s encryption of the backup gives no file: %s' % e
    return ''


def in_use():
    settings = netreport.Settings(core.config(netreport.CONFIG))
    return {'backup': settings.get('enabled') == '1' and settings.get('backup_mail') == '1' and
            bool(settings.get('backup_password'))}


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
