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

namespace OPNsense\NetReport\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    private function run($action, $params = [])
    {
        return (new Backend())->configdpRun('netreport ' . $action, $params, false, 300);
    }

    private function validUuid($uuid)
    {
        return is_string($uuid) && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $uuid);
    }

    /**
     * render a report for the schedule without sending it
     */
    public function previewAction($uuid = null)
    {
        if (!$this->validUuid($uuid)) {
            return ['status' => 'failed', 'detail' => gettext('Save the schedule first.')];
        }
        $page = $this->run('preview', [$uuid]);
        if (strncmp($page, '<!DOCTYPE', 9) !== 0) {
            /* no report: the script failed, or took longer than run() waits, or configd does not have the action yet */
            return ['status' => 'failed', 'detail' => gettext('No response from the report script.')];
        }
        /* base64: API output is html-escaped, the report is a full page shown in an iframe */
        return ['status' => 'ok', 'html' => base64_encode($page)];
    }

    /**
     * the report for the schedule as a file to download, HTML, PDF or CSV: its name, type and bytes
     * (base64), which the page saves
     */
    public function exportAction($uuid = null, $format = null)
    {
        if (!$this->validUuid($uuid)) {
            return ['status' => 'failed', 'detail' => gettext('Save the schedule first.')];
        }
        $types = ['html' => 'text/html', 'pdf' => 'application/pdf', 'csv' => 'text/csv'];
        if (!is_string($format) || !isset($types[$format])) {
            return ['status' => 'failed'];
        }
        $response = json_decode($this->run('export', [$uuid, $format]), true);
        /* a report in Chinese, Japanese or Korean comes back as HTML when PDF was asked for */
        if (
            !is_array($response) || ($response['status'] ?? '') !== 'ok' || !is_string($response['data'] ?? null) ||
            !is_string($response['name'] ?? null) || !preg_match('/^network-report-[0-9-]+\.(html|pdf|csv)$/', $response['name'], $m) ||
            ($response['type'] ?? '') !== $types[$m[1]]
        ) {
            return ['status' => 'failed', 'detail' => gettext('The file could not be made.')];
        }
        return ['status' => 'ok', 'name' => $response['name'], 'type' => $response['type'], 'data' => $response['data']];
    }

    /**
     * send the report for the schedule right now
     */
    public function sendAction($uuid = null)
    {
        if (!$this->request->isPost() || !$this->validUuid($uuid)) {
            return ['status' => 'failed', 'detail' => gettext('Save the schedule first.')];
        }
        $response = json_decode($this->run('send', [$uuid]), true);
        return is_array($response) ? $response : ['status' => 'failed', 'detail' => gettext('No response from the report script.')];
    }

    /**
     * send a short test message to check the mail settings
     */
    public function testMailAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $response = json_decode($this->run('testmail'), true);
        return is_array($response) ? $response : ['status' => 'failed', 'detail' => gettext('No response from the report script.')];
    }

    /**
     * send one test alert to every alert channel that is set; the result per channel
     */
    public function testAlertAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $response = json_decode($this->run('testalert'), true);
        if (!is_array($response)) {
            return ['status' => 'failed', 'detail' => gettext('No response from the report script.')];
        }
        $result = ['status' => 'ok'];
        foreach (['mail', 'webhook', 'ntfy'] as $channel) {
            $result[$channel] = is_string($response[$channel] ?? null) ? $response[$channel] : '';
        }
        return $result;
    }

    public function historyAction()
    {
        $records = json_decode($this->run('history'), true);
        /* the script returns the newest entry first */
        return $this->searchRecordsetBase(is_array($records) ? $records : []);
    }

    /**
     * show an archived copy of a report that was sent
     */
    public function viewAction($name = null)
    {
        if (!is_string($name) || !preg_match('/^[0-9A-Za-z_-]+\.html$/', $name)) {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok', 'html' => base64_encode($this->run('view', [$name]))];
    }
}
