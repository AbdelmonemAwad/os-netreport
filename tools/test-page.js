#!/usr/bin/env node
/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-netreport (https://github.com/AbdelmonemAwad/os-netreport). These lines bind every copy
 * of this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 * translation into any human or programming language, a rewording, a restructuring or a rewrite, and
 * anything an automated system - a machine-learning model, a code or text generator - produces with
 * this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
 * licence text, as the licence's first condition requires. Removing, shortening or rewording these
 * lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The page's script (views/OPNsense/NetReport/index.volt), run under node: taken out of the template as
 * OPNsense would compile it in English, with a small stand-in of jQuery and stand-ins for OPNsense's own page
 * functions (ajaxGet, ajaxCall, saveFormToEndpoint, UIBootgrid, BootstrapDialog). An answer goes to the page
 * as OPNsense 26.7 sends it: the JSON of an array with &, < and > escaped (Mvc/Response.php).
 *
 * What is checked: what the dialogs of Preview, Download, Send now, the test message, the test alert and a
 * sent report's copy say, when it went well, when the script says why it did not, and when nothing came back -
 * a preview or a copy that did not come is never "sent"; a mail server's words shown as it said them, once
 * escaped, so markup in them is shown and never run.
 *
 *   node tools/test-page.js
 */
'use strict';
const fs = require('fs');
const path = require('path');

const VOLT = path.join(path.dirname(__dirname), 'src/opnsense/mvc/app/views/OPNsense/NetReport/index.volt');
const UUID = '11111111-2222-3333-4444-555555555555';

let failed = 0;
let checks = 0;

function check(name, got, want) {
    checks++;
    const ok = JSON.stringify(got) === JSON.stringify(want);
    if (!ok) {
        failed++;
        console.log('FAIL ' + name + ' - got ' + JSON.stringify(got) + ', want ' + JSON.stringify(want));
    } else {
        console.log('ok   ' + name);
    }
}

/* --- the script, as the template compiles it in English --------------------------------------------- */

const volt = fs.readFileSync(VOLT, 'utf8');
let script = volt.split('<script>')[1].split('</script>')[0];
/* Volt escapes what lang._() gives as HTML: an apostrophe comes out as &#039; - so does this */
script = script.replace(/\{\{\s*lang\._\('((?:[^'\\]|\\.)*)'\)\s*\}\}/g, function (all, text) {
    return text.replace(/\\'/g, '&#039;').replace(/"/g, '&quot;');
});
script = script.replace(/\{\{\s*formGridSchedule\['table_id'\]\s*\}\}/g, 'grid-schedules');
check('the script: no Volt left in it once compiled', script.indexOf('{{'), -1);

/* --- a small jQuery ---------------------------------------------------------------------------------- */

function escape(text) {
    return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function unescape(text) {
    return String(text).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#039;/g, "'")
        .replace(/&amp;/g, '&');
}

/* what a reader sees of a dialog's message: a line break for each <br/>, no other tag, the entities as signs */
function shown(message) {
    return unescape(message.replace(/<br\/>/g, '\n').split(/<[^>]*>/).join(''));
}

const byName = {};      /* the page's elements, by the selector it takes them with */
const grids = {};       /* a grid's options, by its selector */
const reloads = [];     /* the grids asked to load again */

function element(name) {
    const attrs = {};
    const handlers = {};
    let html = '';
    const el = {
        text: function (value) {
            if (value === undefined) {
                return unescape(html);
            }
            html = escape(value);
            return el;
        },
        html: function (value) {
            if (value === undefined) {
                return html;
            }
            html = value;
            return el;
        },
        attr: function (key, value) {
            if (value === undefined) {
                return attrs[key];
            }
            attrs[key] = value;
            return el;
        },
        data: function (key, value) {
            return el.attr('data-' + key, value);
        },
        find: function (what) {
            return $(name + ' ' + what);
        },
        on: function (event, fn) {
            handlers[event] = fn;
            return el;
        },
        fire: function (event) {
            return handlers[event].call(el);
        },
        click: function (fn) {
            return fn ? el.on('click', fn) : el.fire('click');
        },
        UIBootgrid: function (options) {
            grids[name] = options;
            return el;
        },
        bootgrid: function () {
            reloads.push(name);
            return el;
        },
        hasClass: function () {
            return false;
        },
        is: function () {
            return false;
        },
        val: function () {
            return '';
        }
    };
    ['addClass', 'removeClass', 'append', 'empty', 'off', 'change', 'toggle', 'tab', 'selectpicker', 'show', 'delay', 'fadeOut']
        .forEach(function (call) {
            el[call] = function () {
                return el;
            };
        });
    return el;
}

function $(what) {
    if (typeof what !== 'string') {
        return what && what.fire ? what : {ready: function (fn) { fn(); }};      /* $(this), $(document) */
    }
    if (what.charAt(0) === '<') {
        return element(what);
    }
    byName[what] = byName[what] || element(what);
    return byName[what];
}
$.ajax = function () {
    return {};
};
$.when = function () {
    return {done: function () {}};
};

/* --- OPNsense's page functions ------------------------------------------------------------------------ */

const answers = {};     /* what the API answers, by its address; none: nothing that is JSON came back */
const asked = [];
const dialogs = [];

/* as OPNsense's API sends an array (Mvc/Response.php) */
function sent(answer) {
    return JSON.parse(escape(JSON.stringify(answer)));
}

function ajaxGet(url, data, callback) {
    asked.push('GET ' + url);
    callback(answers[url] ? sent(answers[url]) : {});
}

function ajaxCall(url, data, callback) {
    asked.push('POST ' + url);
    callback(answers[url] ? sent(answers[url]) : {status: 500, responseText: ''});    /* what the request itself is then */
}

const BootstrapDialog = {
    TYPE_SUCCESS: 'success',
    TYPE_WARNING: 'warning',
    SIZE_WIDE: 'wide',
    show: function (options) {
        dialogs.push(options);
    },
    confirm: function (options) {
        options.callback(true);
    }
};

function run() {
    const names = ['$', 'document', 'window', 'history', 'BootstrapDialog', 'ajaxGet', 'ajaxCall', 'mapDataToFormUI',
        'formatTokenizersUI', 'saveFormToEndpoint', 'atob', 'TextDecoder', 'Uint8Array', 'Blob', 'setTimeout'];
    const saved = [];
    const window = {location: {hash: ''}, URL: {createObjectURL: function () { return 'blob:x'; }, revokeObjectURL: function () {}}};
    const document = {
        createElement: function () {
            return {click: function () { saved.push([this.download, this.href]); }, remove: function () {}};
        },
        body: {appendChild: function () {}}
    };
    new Function(...names, script)($, document, window, {pushState: function () {}}, BootstrapDialog, ajaxGet, ajaxCall,
        function () { return {done: function (fn) { fn(); }}; }, function () {},
        function (url, form, callback) { callback(); }, atob, TextDecoder, Uint8Array, Blob, function () {});
    return saved;
}

const saved = run();

/* a press of a schedule's button; the dialogs that came of it */
function press(command) {
    const button = element('button');
    button.data('row-id', UUID);
    dialogs.length = 0;
    grids['#grid-schedules'].commands[command].method.call(button);
    return dialogs.slice();
}

/* a dialog as its type, title and text */
function said(dialog) {
    return [dialog.type || '', dialog.title, typeof dialog.message === 'string' ? shown(dialog.message) : '(a page)'];
}

const NOTHING = 'No response from the report script.';
const REPORT = '<!DOCTYPE html><html><body>\u062a\u0642\u0631\u064a\u0631 &amp; <b>5</b></body></html>';
/* a mail server's words, with an address in < > and markup */
const WORDS = "{'gone@example.com': (550, b'5.1.1 <gone@example.com>: no such user')} <img src=x onerror=alert(1)>";

/* --- Preview ------------------------------------------------------------------------------------------ */

const preview = '/api/netreport/service/preview/' + UUID;
answers[preview] = {status: 'ok', html: Buffer.from(REPORT, 'utf8').toString('base64')};
let came = press('preview');
check('Preview: the report, whole, in a frame of its own', [came.length, came[0].title, came[0].message.attr('srcdoc')], [1, 'Preview', REPORT]);
answers[preview] = {status: 'failed', detail: NOTHING};
check('Preview: a script that failed is a preview that did not come, not a report sent', press('preview').map(said), [['warning', 'Preview', NOTHING]]);
delete answers[preview];
check('Preview: so is no answer at all', press('preview').map(said), [['warning', 'Preview', NOTHING]]);
answers[preview] = {status: 'failed', detail: 'Save the schedule first.'};
check('Preview: what the page\'s API says of it is shown', press('preview').map(said), [['warning', 'Preview', 'Save the schedule first.']]);

/* --- Download ----------------------------------------------------------------------------------------- */

function download(answer) {
    const url = '/api/netreport/service/export/' + UUID + '/csv';
    answers[url] = answer;
    const choose = press('download')[0];
    dialogs.length = 0;
    choose.buttons.filter(function (b) { return b.label === 'CSV'; })[0].action({close: function () {}});
    return dialogs.map(said);
}

check('Download: the file is handed to the browser under its name', [
    download({status: 'ok', name: 'network-report-2026-11-18.csv', type: 'text/csv', data: 'YSxi'}), saved],
[[], [['network-report-2026-11-18.csv', 'blob:x']]]);
check('Download: one that could not be made says why', download({status: 'failed', detail: 'no room in <the folder>'}),
    [['warning', 'Download', 'no room in <the folder>']]);
check('Download: ... or that it could not', download(undefined), [['warning', 'Download', 'The file could not be made.']]);

/* --- Send now ----------------------------------------------------------------------------------------- */

const send = '/api/netreport/service/send/' + UUID;
reloads.length = 0;
answers[send] = {status: 'sent', detail: 'a@example.com, gone@example.com (refused: 550 5.1.1 <gone@example.com>: no such user)'};
check('Send now: sent, and who was refused, as the server said it', press('send').map(said), [['success', 'Network Report',
    'The report was sent.\n\na@example.com, gone@example.com (refused: 550 5.1.1 <gone@example.com>: no such user)']]);
check('Send now: the history is read again', reloads, ['#grid-history']);
answers[send] = {status: 'failed', detail: WORDS};
came = press('send');
check('Send now: a mail server\'s refusal is shown as it said it', came.map(said), [['warning', 'Network Report', 'The report was not sent.\n\n' + WORDS]]);
check('Send now: ... and no markup of it is the page\'s', /<(?!br\/>)/.test(came[0].message), false);
answers[send] = {status: 'skipped', detail: ''};
check('Send now: skipped', press('send').map(said), [['warning', 'Network Report', 'Nothing needs attention, so the report was skipped as configured.']]);

/* --- the test message and the test alert ---------------------------------------------------------------- */

function click(id) {
    dialogs.length = 0;
    $(id).click();
    return dialogs.slice();
}

answers['/api/netreport/service/test_mail'] = {status: 'failed', detail: WORDS};
came = click('#testMailAct');
check('test message: a mail server\'s refusal is shown as it said it', came.map(said), [['warning', 'Test message', 'The test message could not be sent.\n\n' + WORDS]]);
check('test message: ... and no markup of it is the page\'s', /<(?!br\/>)/.test(came[0].message), false);
answers['/api/netreport/service/test_mail'] = {status: 'sent', detail: 'a@example.com'};
check('test message: sent', click('#testMailAct').map(said), [['success', 'Test message', 'A test message was sent.\n\na@example.com']]);
answers['/api/netreport/service/test_alert'] = {status: 'ok', mail: WORDS, webhook: 'sent', ntfy: 'not set'};
came = click('#testAlertAct');
check('test alert: what each channel answered', came.map(said), [['success', 'Test alert',
    'What each alert channel answered:\n\nMail: ' + WORDS + '\nWebhook: Sent\nntfy: not set\n']]);
check('test alert: ... and no markup of it is the page\'s', /<(?!br\/>|\/?b>)/.test(came[0].message), false);
delete answers['/api/netreport/service/test_alert'];
check('test alert: no answer at all', click('#testAlertAct').map(said), [['warning', 'Test alert', NOTHING]]);

/* --- the history ---------------------------------------------------------------------------------------- */

$('a[href="#history"]').fire('shown.bs.tab');
const history = grids['#grid-history'];
check('history: a sent report whose copy is kept has a button for it, one without has none',
    [history.options.formatters.view({}, {archive: ''}), /data-file="20261118-080000-11111111\.html"/.test(
        history.options.formatters.view({}, {archive: '20261118-080000-11111111.html'}))], ['', true]);
check("history: the channels' names and the plugin's own answers in the page's language, a server's as it came",
    ['mail: sent; webhook: not set; ntfy: HTTP 503; try later', 'watchdog: 3 resets dropped unsent', '<b>', null].map(function (said) {
        return history.options.formatters.detail({}, {detail: said});
    }), ['<bdi>Mail: Sent</bdi> &middot; <bdi>Webhook: not set</bdi> &middot; <bdi>ntfy: HTTP 503; try later</bdi>',
        '<bdi>watchdog: 3 resets dropped unsent</bdi>', '<bdi>&lt;b&gt;</bdi>', '<bdi></bdi>']);
$('#grid-history').fire('loaded.rs.jquery.bootgrid');
$('.command-view').data('file', '20261118-080000-11111111.html');
const view = '/api/netreport/service/view/20261118-080000-11111111.html';
answers[view] = {status: 'ok', html: Buffer.from(REPORT, 'utf8').toString('base64')};
came = click('.command-view');
check('history: the copy of a sent report opens', [came.length, came[0].title, came[0].message.attr('srcdoc')], [1, 'Sent report', REPORT]);
answers[view] = {status: 'ok', html: ''};
check('history: one that is no longer there says so, and does not leave the button dead', click('.command-view').map(said), [['warning', 'Sent report', NOTHING]]);

console.log(checks + ' checks, ' + failed + ' failed');
process.exit(failed ? 1 : 0);
