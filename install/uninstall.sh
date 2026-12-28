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
# Remove the Network Report plugin files. Settings stay in config.xml and the
# history in /var/db/netreport, so a later reinstall picks up where it left off.

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[n]etreport/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-netreport-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-netreport-selfcheck \
    /usr/local/etc/cron.d/netreport-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/NetReportSelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/netreport.pkgsave \
    /usr/local/etc/cron.d/netreport-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-netreport-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/60-netreport.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-netreport-selfcheck.pkgsave
# selfcheck: end
# its record too, so that a later install looks for itself and holds nothing off from before
rm -rf /var/db/os-netreport

# the cron entry of the daily self-update an install before 2026-10-20 had, so that it cannot
# reinstall half way through this
rm -f /usr/local/etc/cron.d/netreport-update
rm -rf /usr/local/share/os-netreport
rm -f /usr/local/etc/cron.d/netreport
rm -f /usr/local/etc/rc.syshook.d/start/60-netreport
rm -f /usr/local/share/pkg/triggers/os-netreport.ucl
rm -f /usr/local/opnsense/service/conf/actions.d/actions_netreport.conf
rm -rf /usr/local/opnsense/scripts/netreport
# /var/db/netreport/i18n-owned.json, the merge's record of the GUI strings it wrote, stays with the
# history: the strings stay in the catalogues, and with their record a later install still corrects
# them; without it, it would leave them as it found them until an OPNsense update replaced them
# the alerts' places in the logs they follow (alerts.py): a later install starts from where the logs
# are then, and does not send what was written while this plugin was away
rm -f /var/db/netreport/alerts-state.json
# the devices it found reaching a command-and-control list: with nothing to keep it current, the
# list would stay for os-portguard to read as if it were current
rm -f /var/db/netreport/infected.json
# the last count's connections (usage.py): a later install counts from its own first read, and keeps
# the counts themselves, usage.db, with the history
rm -f /var/db/netreport/usage-conns.json
# the menu file place-menu.sh wrote, which no list of the package's files names
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/NetReport/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/NetReport/Menu 2> /dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/NetReport
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/NetReport
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/NetReport
service configd restart > /dev/null
# the menu and ACL caches: in /var/lib/php/tmp on 26.7, /tmp before it
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
echo "Network Report removed"
