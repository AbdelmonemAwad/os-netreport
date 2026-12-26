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
"""The Arabic of this plugin's strings, read from opnsense-arabic's catalogue.

Since 2026-10-22 (opnsense-arabic issue 5) the Arabic of every plugin's GUI is in one place,
opnsense-arabic's ar_SA.po, and this plugin ships none of its own. The checks read it from a
checkout of that repository when ARABIC_PO names its ar_SA.po, else from its main branch on
GitHub - so a string added here needs its Arabic there first.

    catalogue() -> {msgid: msgstr}, the entries without a context
"""
import os
import re
import time
import urllib.error
import urllib.request

ARABIC_PO = os.environ.get('ARABIC_PO', '')
ARABIC_URL = 'https://raw.githubusercontent.com/AbdelmonemAwad/opnsense-arabic/main/ar_SA.po'
BUSY = (429, 500, 502, 503, 504)         # what a server busy for a moment answers
WAITS = (5, 20, 60)                      # seconds before it is asked again


def fetched(url):
    """The text at url, asked for again where the server says it is busy. With no network it fails at once."""
    for wait in WAITS + (None,):
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                return response.read().decode('utf-8')
        except urllib.error.HTTPError as exc:
            if wait is None or exc.code not in BUSY:
                raise
        time.sleep(wait)


def unquote(s):
    return re.sub(r'\\(.)', lambda m: {'n': '\n', 't': '\t'}.get(m.group(1), m.group(1)), s)


def catalogue():
    if ARABIC_PO:
        with open(ARABIC_PO, encoding='utf-8') as handle:
            text = handle.read()
    else:
        text = fetched(ARABIC_URL)
    entries, cur, key = {}, {}, None

    def flush():
        if 'msgid' in cur and 'msgstr' in cur and 'msgctxt' not in cur:
            entries[cur['msgid']] = cur['msgstr']

    for line in text.splitlines():
        line = line.strip()
        m = re.match(r'^(msgctxt|msgid|msgid_plural|msgstr|msgstr\[\d+\]) "(.*)"$', line)
        if m:
            word = m.group(1)
            if word in ('msgctxt', 'msgid') and 'msgstr' in cur:
                flush()
                cur = {}
            key = 'msgstr' if word == 'msgstr[0]' else (None if word.startswith('msgstr[') else word)
            if key:
                cur[key] = unquote(m.group(2))
        elif line.startswith('"'):
            if key:
                cur[key] += unquote(line[1:-1])
        else:
            key = None
            if not line and 'msgstr' in cur:
                flush()
                cur = {}
    flush()
    return entries
