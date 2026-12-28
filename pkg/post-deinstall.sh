#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-netreport (https://github.com/AbdelmonemAwad/os-netreport). These lines bind every copy
# of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-netreport have been removed. pkg does not run this
# during an upgrade - it runs the new post-install instead - so everything here may assume
# the plugin is going for good.
#
# pkg has already removed every file the package owns, including the cron line in
# /usr/local/etc/cron.d/netreport and the boot hook, and every directory under them that
# it created and that is now empty. What is left is what pkg cannot know about: the entry
# this plugin made in config.xml, the GUI's caches, three files of the plugin's state, the
# self-check's record, and what the self-update keeps.

# A self-check still waiting for pkg to end is stopped first: it would find its own files gone, and leave a
# record that says so. The bracket keeps the pattern from matching a shell that carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[n]etreport/selfcheck' 2> /dev/null || true

# A release installed over this package brought files pkg does not know of, a hook or a line in cron among
# them. install/copy-files.sh keeps the list of what it laid down: what pkg left of it goes too.
if [ -f /usr/local/share/os-netreport/files ]; then
	while IFS= read -r FILE; do
		rm -f "/usr/local/${FILE}" "/usr/local/${FILE}.pkgsave"
	done < /usr/local/share/os-netreport/files
fi

# Take the plugin back out of config.xml's system/firmware/plugins. Left in, it would be a
# plugin OPNsense believes it is managing and cannot find, and the next plugin sync would
# try to install it from a repository that has never heard of it.
if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-netreport > /dev/null 2>&1 || true
fi

# actions_netreport.conf is gone; configd is still holding it.
if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg leaves it behind and
# the menu would keep the entry. Its directory goes with it, and the model's if that is empty now.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/NetReport/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/NetReport/Menu \
    /usr/local/opnsense/mvc/app/models/OPNsense/NetReport 2> /dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# The alerts' places in the logs they follow (alerts.py): a later install starts from where the
# logs are then, and does not send what was written while the plugin was away.
rm -f /var/db/netreport/alerts-state.json

# The devices it found reaching a command-and-control list: with nothing to keep it current, the
# list would stay for os-portguard to read as if it were current.
rm -f /var/db/netreport/infected.json

# The last count's connections (usage.py): a later install counts from its own first read, and keeps
# the counts themselves, usage.db, with the history.
rm -f /var/db/netreport/usage-conns.json

# The self-check's record, so that a later install looks for itself and holds nothing off from before.
rm -rf /var/db/os-netreport

# And what the self-update keeps, which it writes outside pkg: its lock from the first check on, and what it
# installed where it took a release over this package. Left there, os-xgs-npu takes the plugin for one whose
# install failed, and installs it again with its next update.
rm -rf /usr/local/share/os-netreport

# What Python compiled beside the scripts is not the package's either, and would keep their directory there.
rm -rf /usr/local/opnsense/scripts/netreport/__pycache__

# system_cache_flush(): without it the menu keeps a dead entry and the user manager keeps
# an ACL tag pointing at a page that is not there, for up to an hour each.
if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# Three things are kept on purpose, and all three are named here rather than left for
# somebody to find later:
#
#   the settings in config.xml, including the schedule and the recipients.
#
#   /var/db/netreport - the device database, the history and the archived reports. Without
#   it a reinstall has never seen any of these devices before and the first report calls
#   the whole network new.  Remove it with:  rm -rf /var/db/netreport
#
#   the strings merged into the GUI gettext catalogues. They are msgids that nothing on
#   the machine asks for any more, so they are never looked up, and the next update of
#   opnsense-lang, which owns those files, replaces them outright. There is no supported
#   way to take one string back out of a compiled .mo, which is why this does not try.
#   Until then pkg check -s opnsense-lang will name each altered catalogue; that is the
#   hand installation's doing as much as the package's, and it is not a fault. Their
#   record, /var/db/netreport/i18n-owned.json, stays with them: with it a reinstall still
#   knows those strings for its own and corrects them; without it, it would leave them as
#   it found them, as on a machine merged before there was a record, until opnsense-lang
#   replaced the catalogues.
echo "Network Report removed; the settings in config.xml are kept"
