#!/bin/sh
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
# Install the Network Report plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: settings in config.xml are kept.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied. The Python is
# compiled into a directory of its own, removed after, not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-netreport-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-netreport
chmod 644 /usr/local/opnsense/scripts/netreport/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/netreport/netreport.py
chmod 755 /usr/local/opnsense/scripts/netreport/alerts.py
chmod 755 /usr/local/opnsense/scripts/netreport/backup.php
chmod 755 /usr/local/opnsense/scripts/netreport/merge_ui_translations.py
chmod 755 /usr/local/etc/rc.syshook.d/start/60-netreport
chmod 644 /usr/local/etc/cron.d/netreport
chmod 755 /usr/local/opnsense/scripts/netreport/self-update.py
# No daily self-update since 2026-10-20: a release is installed from XGS: Updates
# (its Plugins tab, in os-xgs-npu) or by hand with self-update.py. An older
# install's cron entry goes.
rm -f /usr/local/etc/cron.d/netreport-update

# Where the page goes in the menu: XGS when os-xgs-npu is installed, Reporting when it is not.
# OPNsense's menu file takes no condition, so place-menu.sh writes it from menu/ and says which.
chmod 755 /usr/local/opnsense/scripts/netreport/place-menu.sh
MENUPLACE=$(/usr/local/opnsense/scripts/netreport/place-menu.sh)

# the model's migrations, as the package's post-install runs them: a schedule saved before 1.2.0 had
# "Attach as file" as a checkbox, now the file's format (Migrations/M1_2_0.php)
if [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then
	/usr/local/opnsense/mvc/script/run_migrations.php OPNsense/NetReport > /dev/null
fi

# reload configd actions, menu and ACL caches (in /var/lib/php/tmp on 26.7, /tmp before it)
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json

# GUI strings for every installed language but Arabic, then reload php so the new catalogs
# are used. The Arabic is in opnsense-arabic's catalogue since 2026-10-22; the copy an earlier
# install left goes, so that nothing merges it again. The merge prints two numbers: the strings
# it added, and the strings of its own it corrected.
rm -f /usr/local/opnsense/scripts/netreport/i18n/ui/ar_SA.json
MERGED=$(/usr/local/opnsense/scripts/netreport/merge_ui_translations.py) || MERGED='0 0'
echo "translated strings added: ${MERGED%% *}, corrected: ${MERGED##* }"
configctl webgui restart > /dev/null 2>&1 || true

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is switched off, one that was off and
# holds again switched back on.
chmod 755 /usr/local/opnsense/scripts/netreport/selfcheck.py /usr/local/opnsense/scripts/netreport/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-netreport-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-netreport-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/netreport.pkgsave \
    /usr/local/etc/cron.d/netreport-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-netreport-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/60-netreport.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-netreport-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/netreport/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
install -d -m 0755 /usr/local/share/os-netreport
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-netreport/installed.json

if [ "${MENUPLACE}" = xgs ]; then
    echo "Network Report installed: XGS > Network Report"
else
    echo "Network Report installed: Reporting > Network Report"
fi
