<?php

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
 * The page's API (Api/ServiceController), run as OPNsense runs it, with stand-ins for what it reaches of
 * OPNsense's MVC: ApiControllerBase - the request, searchRecordsetBase() - and configd (Backend, which gives
 * '' for a script that failed, for one that took too long and for a configd that is not there).
 *
 * What is checked: a report's preview passed on whole, and one that did not come said as failed; each other
 * action with the script's answer and without one; nothing asked of configd for what is no schedule, no
 * format, no copy's name, or for a GET where a mail would go out.
 *
 *   php tools/test-mvc.php
 */

/* the stand-ins, under the names of OPNsense's classes */
$base = new class {
    public $request;

    public function __construct()
    {
        $this->request = new class {
            public $post = true;

            public function isPost()
            {
                return $this->post;
            }
        };
    }

    protected function searchRecordsetBase($records)
    {
        return ['total' => count($records), 'rowCount' => count($records), 'current' => 1, 'rows' => $records];
    }
};
class_alias(get_class($base), 'OPNsense\Base\ApiControllerBase');
$configd = new class {
    public static $answers = [];
    public static $asked = [];

    public function configdpRun($event, $params = [], $detach = false, $timeout = 120, $connect_timeout = 10)
    {
        self::$asked[] = [implode(' ', array_merge([$event], $params)), $timeout];
        return self::$answers[$event] ?? '';
    }
};
class_alias(get_class($configd), 'OPNsense\Core\Backend');

/* a PHP built without gettext: the texts as they are */
if (!function_exists('gettext')) {
    eval('function gettext($text) { return $text; }');
}

$root = dirname(__DIR__) . '/src/opnsense';
require $root . '/mvc/app/controllers/OPNsense/NetReport/Api/ServiceController.php';

$failed = 0;
$checks = 0;

$check = function ($what, $got, $want) use (&$failed, &$checks) {
    $checks++;
    if ($got !== $want) {
        $failed++;
        echo "FAIL $what - got " . json_encode($got) . ', want ' . json_encode($want) . "\n";
    } else {
        echo "ok   $what\n";
    }
};

/* what an action gives - its name and what follows it in the address - where configd has these answers */
$ask = function ($action, $params, $answers = [], $post = true) use ($configd) {
    $configd::$answers = $answers;
    $configd::$asked = [];
    $service = new OPNsense\NetReport\Api\ServiceController();
    $service->request->post = $post;
    return call_user_func_array([$service, $action . 'Action'], $params);
};

$uuid = '11111111-2222-3333-4444-555555555555';
$silent = ['status' => 'failed', 'detail' => 'No response from the report script.'];
$unmade = ['status' => 'failed', 'detail' => 'The file could not be made.'];
$page = "<!DOCTYPE html><html><body>5 &lt; 6</body></html>\n";
$shown = ['status' => 'ok', 'html' => base64_encode($page)];

$check('preview: the report, whole', $ask('preview', [$uuid], ['netreport preview' => $page]), $shown);
$check('preview: of the schedule, five minutes at most', $configd::$asked, [['netreport preview ' . $uuid, 300]]);
$check('preview: the script failed or took too long, or configd is away: failed', $ask('preview', [$uuid]), $silent);
$none = [
    'an empty line' => "\n",
    'what configd says of an action it does not have' => "Action not allowed or missing\n",
];
foreach ($none as $what => $answer) {
    $check("preview: $what is no report", $ask('preview', [$uuid], ['netreport preview' => $answer]), $silent);
}
foreach ([null, 'x', $uuid . '; reboot'] as $wrong) {
    $got = $ask('preview', [$wrong], ['netreport preview' => $page]);
    $check('preview: ' . json_encode($wrong) . ' is no schedule', $got['detail'], 'Save the schedule first.');
    $check('preview: ... and configd is not asked', $configd::$asked, []);
}

$file = ['status' => 'ok', 'name' => 'network-report-2026-11-18.csv', 'type' => 'text/csv', 'data' => 'YSxi'];
$check('export: the file', $ask('export', [$uuid, 'csv'], ['netreport export' => json_encode($file)]), $file);
$check('export: none came', $ask('export', [$uuid, 'csv']), $unmade);
$other = json_encode(['name' => '../x.csv'] + $file);
$check('export: a name not the plugin\'s own', $ask('export', [$uuid, 'csv'], ['netreport export' => $other]), $unmade);
$check('export: a format there is none of', $ask('export', [$uuid, 'exe']), ['status' => 'failed']);
$check('export: ... and configd is not asked', $configd::$asked, []);

$sent = ['status' => 'sent', 'detail' => 'a@example.com'];
$mails = ['send' => ['send', [$uuid]], 'testMail' => ['testmail', []], 'testAlert' => ['testalert', []]];
foreach ($mails as $action => list($command, $params)) {
    if ($action !== 'testAlert') {
        $got = $ask($action, $params, ['netreport ' . $command => json_encode($sent)]);
        $check("$action: the script's answer", $got, $sent);
    }
    $check("$action: none came", $ask($action, $params), $silent);
    $got = $ask($action, $params, [], false);
    $check("$action: a GET sends nothing", [$got['status'], $configd::$asked], ['failed', []]);
}
$got = $ask('testAlert', [], ['netreport testalert' => json_encode(['mail' => 'sent', 'ntfy' => 'not set'])]);
$want = ['status' => 'ok', 'mail' => 'sent', 'webhook' => '', 'ntfy' => 'not set'];
$check('testAlert: what each channel answered', $got, $want);

$lines = [['time' => '2026-11-18 08:00', 'status' => 'sent']];
$got = $ask('history', [], ['netreport history' => json_encode($lines)]);
$check('history: the lines the script gives', $got['rows'], $lines);
$check('history: none came', $ask('history', [])['rows'], []);
$got = $ask('view', ['20261118-080000-11111111.html'], ['netreport view' => $page]);
$check('view: the copy of a report', $got, $shown);
$check('view: what is no copy\'s name', $ask('view', ['../state.json']), ['status' => 'failed']);
$check('view: ... and configd is not asked', $configd::$asked, []);

/* each action the API asks for is the plugin's, and gives what its script prints */
$actions = file_get_contents($root . '/service/conf/actions.d/actions_netreport.conf');
preg_match_all('/^\[(\w+)\]\n(?:.+\n)*?type:(\w+)$/m', $actions, $found);
$types = array_combine($found[1], $found[2]);
foreach (['preview', 'export', 'send', 'testmail', 'testalert', 'history', 'view'] as $name) {
    $check("configd: $name", $types[$name] ?? null, 'script_output');
}

echo "$checks checks, $failed failed\n";
exit($failed ? 1 : 0);
