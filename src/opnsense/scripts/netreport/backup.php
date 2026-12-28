#!/usr/local/bin/php
<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-netreport (https://github.com/AbdelmonemAwad/os-netreport). These lines bind every
 * copy of this file and every work made from it or from any part of it, whole or in excerpt: a
 * port, a translation into any human or programming language, a rewording, a restructuring or a
 * rewrite, and anything an automated system - a machine-learning model, a code or text generator -
 * produces with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * config.xml encrypted as System: Configuration: Backups encrypts a download - with the same class,
 * OPNsense\Backup\Local, so that page restores it with the password. The password comes on stdin
 * (netreport.py's weekly backup), the encrypted file goes to stdout. Exit 2: no password, 1: failed.
 * The argument is a folder of this run's own, for the files OPNsense writes for openssl.
 */

require_once('script/load_phalcon.php');

/* OPNsense's encrypt writes the password and config.xml beside its output for openssl, in its tempDir: readable by
 * root alone while they are there, and in the folder named, which netreport.py removes whole when this has ended or
 * was cut short. An OPNsense whose tempDir cannot be set has them where it puts them. */
umask(0077);
if (isset($argv[1]) && is_dir($argv[1]) && method_exists('OPNsense\Core\AppConfig', 'update')) {
    (new OPNsense\Core\AppConfig())->update('application.tempDir', $argv[1]);
}

$pass = stream_get_contents(STDIN);
if ($pass === false || $pass === '') {
    fwrite(STDERR, "no backup password\n");
    exit(2);
}
/* read under the lock OPNsense's own readers take: a save empties the file, then writes it, and a backup of half of
 * one would be encrypted and mailed like any. One held longer than 10 s is held for something else. */
$file = @fopen(defined('NETREPORT_CONFIG') ? NETREPORT_CONFIG : '/conf/config.xml', 'r');
for ($i = 0; $file && $i < 100 && !flock($file, LOCK_SH | LOCK_NB); $i++) {
    usleep(100000);
}
$data = $file ? stream_get_contents($file) : false;
if ($file) {
    fclose($file);
}
if ($data === false || $data === '') {
    fwrite(STDERR, "config.xml could not be read\n");
    exit(1);
}
$out = (new OPNsense\Backup\Local())->encrypt($data, $pass);
if ($out === null) {
    fwrite(STDERR, "the configuration could not be encrypted\n");
    exit(1);
}
echo $out;
