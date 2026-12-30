"""P6: real ingress evidence is neither a demo result nor process authentication."""
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'engine'))
import onboarding
import transparent as tr
import event_store as es
import panel
import ner_engine
from test_inspection_report import _ProxyHarness

PHONE = '1' + '3' + '0' + '0' * 8


class MarkerTests(unittest.TestCase):
    def test_ner_never_receives_marker(self):
        _, marker = onboarding.create('proxy', '', 'fp', 0)
        with tr.demo_store_scope(), mock.patch.object(tr, 'NER_ENABLED', True), \
                mock.patch.object(ner_engine, 'is_ner_available', return_value=True), \
                mock.patch.object(ner_engine, 'extract_entities', return_value=[]) as detect:
            tr._new_session('verify-ner')
            self.addCleanup(tr._drop, 'verify-ner')
            tr.mask('before ' + marker + ' after', 'verify-ner')
            self.assertTrue(detect.called)
            self.assertTrue(all(marker not in call.args[0] for call in detect.call_args_list))

    def test_marker_bypasses_rules_and_ner_but_neighbors_are_scanned(self):
        _, marker = onboarding.create('proxy', 'client', 'fp', 0, 'marker', now=100)
        with tr.demo_store_scope(), mock.patch.object(tr, 'NER_ENABLED', False), \
                mock.patch.object(tr, 'CUSTOM_WORDS', {marker: 'VERIFY', 'MASKIT': 'VERIFY'}):
            sid = 'onboarding-unit'
            tr._new_session(sid)
            self.addCleanup(tr._drop, sid)
            result = tr.mask(PHONE + ' ' + marker + ' ' + PHONE, sid)
            self.assertIn(marker, result)
            self.assertNotIn(PHONE, result)
            self.assertNotIn(marker, tr.sessions[sid]['fwd'])
            self.assertIn(hashlib.sha256(marker.encode()).hexdigest(),
                          tr.sessions[sid]['verification'])

    def test_all_log_modes_strip_markers_without_mutating_input(self):
        _, marker = onboarding.create('proxy', '', 'fp', 0, 'marker')
        record = {'type': 'MASK', 'dialog': marker, 'items': [{'label': 'TEST', 'original': marker}]}
        for mode in ('summary', 'trace', 'detailed'):
            with mock.patch.object(es, 'effective_log_mode', return_value=mode):
                self.assertNotIn(marker, json.dumps(es.project_event_for_log(record)))
        self.assertEqual(record['dialog'], marker)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.record, self.marker = onboarding.create('proxy', 'client', 'fp', 10, 'marker', now=100)

    def row(self, **overrides):
        return dict(seq=11, ts=101, type='MASK', ingress='proxy', upstream='client', sid='s',
                    verification={hashlib.sha256(self.marker.encode()).hexdigest(): True}, **overrides)

    def test_matching_entry_is_observed_without_claiming_response_success(self):
        result = onboarding.advance(self.record, [self.row()], 'fp', now=102)
        self.assertEqual(result['status'], 'observed')
        self.assertEqual(result['evidence']['seq'], 11)
        self.assertNotIn(self.marker, json.dumps(result))

    def test_wrong_ingress_client_demo_old_and_wrong_marker_do_not_verify(self):
        for changes in ({'ingress': 'ext'}, {'upstream': 'other'}, {'type': 'DEMO'},
                        {'ts': 99}, {'verification': {}}, {'seq': 10}):
            row = self.row()
            row.update(changes)
            result = onboarding.advance(dict(self.record), [row], 'fp', now=102)
            self.assertEqual(result['status'], 'pending', changes)

    def test_configuration_change_and_expiry_invalidate_evidence(self):
        observed = onboarding.advance(self.record, [self.row()], 'fp', now=102)
        self.assertEqual(onboarding.advance(observed, [], 'changed', now=103)['status'], 'stale')
        self.assertEqual(onboarding.advance(self.record, [], 'fp', now=1000)['status'], 'expired')

    def test_weak_mode_is_explicit_and_does_not_require_marker(self):
        record, marker = onboarding.create('ext', '', 'fp', 0, 'window', now=100)
        self.assertIsNone(marker)
        result = onboarding.advance(record, [{'seq': 1, 'ts': 101, 'type': 'MASK', 'ingress': 'ext'}], 'fp', now=102)
        self.assertEqual(result['mode'], 'window')
        self.assertEqual(result['status'], 'observed')


class PanelTests(unittest.TestCase):
    def test_disabling_extension_invalidates_fingerprint(self):
        self.assertNotEqual(panel._verification_fingerprint({'ext_bridge_enabled': True}),
                            panel._verification_fingerprint({'ext_bridge_enabled': False}))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for obj, key, value in ((panel, 'DATA_ROOT', Path(tmp.name)),
                                (panel, 'load_config', lambda: {'upstreams': [{'name': 'client', 'port': 5800}]}),
                                (panel, 'fetch_events', mock.Mock(return_value=[]))):
            p = mock.patch.object(obj, key, value)
            p.start()
            self.addCleanup(p.stop)
        self.client = panel.app.test_client()
        self.headers = {'X-Shield-Token': panel.API_TOKEN}

    def test_start_persists_only_digest_and_is_guarded(self):
        url = '/api/onboarding/verification'
        self.assertEqual(self.client.post(url, json={}).status_code, 403)
        response = self.client.post(url, json={'ingress': 'proxy', 'upstream': 'client'}, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        saved = (panel.DATA_ROOT / 'onboarding-verification.json').read_text()
        self.assertNotIn(result['marker'], saved)
        self.assertEqual(self.client.get(url, headers=self.headers).get_json()['status'], 'pending')

    def test_preview_download_and_save_use_identical_bytes(self):
        with mock.patch.object(panel, '_diagnostics_payload', return_value={'schema': 2, 'generated_at': 1}):
            preview = self.client.post('/api/diagnostics/preview', headers=self.headers)
        self.assertEqual(preview.status_code, 200)
        data = preview.get_json()
        download = self.client.get('/api/diagnostics?preview_id=' + data['id'], headers=self.headers)
        self.assertEqual(download.data.decode(), data['body'])
        saved = self.client.post('/api/diagnostics/save', json={'preview_id': data['id']}, headers=self.headers).get_json()
        self.assertEqual(Path(saved['path']).read_bytes(), download.data)
        self.assertEqual(saved['size'], len(download.data))
        self.assertEqual(self.client.get('/api/diagnostics?preview_id=missing', headers=self.headers).status_code, 410)

    def test_diagnostics_strip_markers_even_in_nested_metadata(self):
        _, marker = onboarding.create('proxy', '', 'fp', 0, 'marker')
        payload = {'upstreams': [{'name': marker}], 'verification': {'private': True}, 'log_tail': [marker]}
        with mock.patch.object(panel, '_diagnostics_payload', return_value=payload):
            response = self.client.post('/api/diagnostics/preview', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(marker, response.get_json()['body'])
        self.assertNotIn('verification', json.loads(response.get_json()['body']))

    def test_extension_zero_hit_marker_still_produces_evidence(self):
        _, marker = onboarding.create('ext', '', 'fp', 0)
        with mock.patch.object(panel, '_ext_cfg', return_value={'ext_record_events': False}), \
                mock.patch.dict(panel._ext_cfg_state, {'ext_bridge_enabled': True}), \
                mock.patch.object(tr, '_maybe_reload'), mock.patch.object(tr, 'NER_ENABLED', False), \
                mock.patch.object(tr, 'enqueue_event') as emit, mock.patch.object(tr, '_log'):
            response = self.client.post('/api/ext/mask', json={'text': marker}, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.addCleanup(tr._drop, response.get_json()['sid'])
        self.assertEqual(response.get_json()['masked_text'], marker)
        self.assertEqual(emit.call_args.args[0]['verification'], {onboarding.digest(marker): True})
        self.assertNotIn(marker, json.dumps(emit.call_args.args[0]))


class ProxyEvidenceTests(_ProxyHarness):
    def test_stdout_correlation_is_absent_from_diagnostics(self):
        _, marker = onboarding.create('proxy', '', 'fp', 0)
        tr._new_session('verify-stdout')
        tr.mask(marker, 'verify-stdout')
        with mock.patch.object(tr, '_log') as log:
            tr._emit('MASK', sid='verify-stdout')
        body = panel._diagnostic_body({'log_tail': [panel._scrub_text(log.call_args.args[0])]})
        self.assertNotIn(onboarding.digest(marker), body)

    def test_real_request_preserves_marker_and_emits_only_digest(self):
        _, marker = onboarding.create('proxy', '', 'fp', 0)
        flow = self._flow({'messages': [{'role': 'user', 'content': PHONE + ' ' + marker}]})
        with mock.patch.object(tr, 'NER_ENABLED', False), mock.patch.object(tr, 'write_runtime_metrics'), \
                mock.patch.object(tr, '_ENGINE_DEADLINE_S', 3):
            self._drive(flow)
        self.assertIsNone(flow.response)
        self.assertIn(marker.encode(), flow.request.content)
        self.assertNotIn(PHONE.encode(), flow.request.content)
        masks = [event for event in self.events if event['type'] == 'MASK']
        self.assertEqual(masks[0]['verification'], {onboarding.digest(marker): True})
        self.assertNotIn(marker, json.dumps(self.events))


class UiHintsTests(unittest.TestCase):
    """新功能与首次引导已读状态的后端持久化与鉴权契约（跨桌面端 / WebUI / Docker 同步）。"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = mock.patch.object(panel, 'DATA_ROOT', Path(tmp.name))
        p.start()
        self.addCleanup(p.stop)
        self.client = panel.app.test_client()
        self.headers = {'X-Shield-Token': panel.API_TOKEN}

    def test_ui_hints_guarded_monotonic_merge_and_status_exposure(self):
        url = '/api/onboarding/hints'
        self.assertEqual(self.client.get(url).status_code, 403)
        self.assertEqual(self.client.post(url, json={'onboarding_completed': True}).status_code, 403)

        init_get = self.client.get(url, headers=self.headers)
        self.assertEqual(init_get.status_code, 200)
        self.assertEqual(init_get.get_json()['ui_hints'], {
            'whats_new_seen_version': '',
            'whats_new_seen_features': [],
            'onboarding_completed': False,
        })

        # 类型非法拦截
        for bad in ([], {'whats_new_seen_version': 123}, {'whats_new_seen_features': ['ok', 9]},
                    {'onboarding_completed': 'yes'}):
            self.assertEqual(self.client.post(url, json=bad, headers=self.headers).status_code, 400)

        # 增量合并：已点特征取并集、版本号只升不降
        r1 = self.client.post(url, json={
            'whats_new_seen_version': '0.22.0',
            'whats_new_seen_features': ['files-workbench'],
            'onboarding_completed': True,
        }, headers=self.headers)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()['ui_hints'], {
            'whats_new_seen_version': '0.22.0',
            'whats_new_seen_features': ['files-workbench'],
            'onboarding_completed': True,
        })

        r2 = self.client.post(url, json={
            'whats_new_seen_version': '0.21.0',
            'whats_new_seen_features': ['visual-masking', 'files-workbench'],
        }, headers=self.headers)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json()['ui_hints'], {
            'whats_new_seen_version': '0.22.0',
            'whats_new_seen_features': ['files-workbench', 'visual-masking'],
            'onboarding_completed': True,
        })

        # 帮助中心重看引导允许把 onboarding_completed 置回 False，但不回退已点新功能
        r3 = self.client.post(url, json={'onboarding_completed': False}, headers=self.headers)
        self.assertEqual(r3.status_code, 200)
        self.assertEqual(r3.get_json()['ui_hints']['onboarding_completed'], False)
        self.assertEqual(r3.get_json()['ui_hints']['whats_new_seen_features'], ['files-workbench', 'visual-masking'])

        # /api/status 同步暴露 ui_hints
        st = self.client.get('/api/status', headers=self.headers)
        self.assertEqual(st.status_code, 200)
        self.assertEqual(st.get_json()['ui_hints'], {
            'whats_new_seen_version': '0.22.0',
            'whats_new_seen_features': ['files-workbench', 'visual-masking'],
            'onboarding_completed': False,
        })

    def test_ui_hints_semver_prerelease_and_corrupt_or_readonly_fallback(self):
        url = '/api/onboarding/hints'
        # 四段式与 prerelease 版本单调比较：0.22.0-beta.1 < 0.22.0-beta.2 < 0.22.0 < 0.22.0.1
        self.client.post(url, json={'whats_new_seen_version': '0.22.0-beta.2'}, headers=self.headers)
        r_low = self.client.post(url, json={'whats_new_seen_version': '0.22.0-beta.1'}, headers=self.headers)
        self.assertEqual(r_low.get_json()['ui_hints']['whats_new_seen_version'], '0.22.0-beta.2')

        r_rel = self.client.post(url, json={'whats_new_seen_version': '0.22.0'}, headers=self.headers)
        self.assertEqual(r_rel.get_json()['ui_hints']['whats_new_seen_version'], '0.22.0')

        r_four = self.client.post(url, json={'whats_new_seen_version': '0.22.0.1'}, headers=self.headers)
        self.assertEqual(r_four.get_json()['ui_hints']['whats_new_seen_version'], '0.22.0.1')

        # 磁盘 JSON 损坏时不崩溃，安全回退默认结构
        (panel.DATA_ROOT / 'onboarding-hints.json').write_text('{corrupt json', encoding='utf-8')
        self.assertEqual(self.client.get(url, headers=self.headers).get_json()['ui_hints'], {
            'whats_new_seen_version': '',
            'whats_new_seen_features': [],
            'onboarding_completed': False,
        })

        # 只读 DATA_ROOT 写失败时不返回 500，降级返回 persisted=False 且无残余 .tmp
        with mock.patch('os.open', side_effect=PermissionError('read-only mount')):
            ro = self.client.post(url, json={'onboarding_completed': True}, headers=self.headers)
        self.assertEqual(ro.status_code, 200)
        ro_json = ro.get_json()
        self.assertTrue(ro_json['ok'])
        self.assertFalse(ro_json['persisted'])
        self.assertTrue(ro_json['ui_hints']['onboarding_completed'])
        self.assertFalse((panel.DATA_ROOT / 'onboarding-hints.tmp').exists())


class SubscriptionOnboardingContractsTests(unittest.TestCase):
    """官方订阅新功能的新手引导（What's New + 首次安装向导 + 帮助中心）静态契约。"""

    def test_subscription_registered_in_whats_new_first_run_and_help_center(self):
        src = Path(__file__).resolve().parents[1] / 'frontend' / 'src'
        read = lambda rel: (src / rel).read_text(encoding='utf-8')

        whats_new = read('lib/whatsNew.ts')
        self.assertIn("id: 'subscription-channel'", whats_new)
        self.assertIn("route: '/subscription'", whats_new)
        self.assertIn("navId: 'subscription'", whats_new)
        self.assertIn("targetId: 'subscription-one-click-card'", whats_new)
        self.assertIn("icon: 'subscription'", whats_new)

        dlg = read('components/onboarding/WhatsNewDialog.tsx')
        self.assertIn("kind === 'subscription'", dlg)

        layout = read('components/layout/AppLayout.tsx')
        self.assertIn("routeLocation.pathname === '/subscription'", layout)
        self.assertIn("markFeatureSeen('subscription-channel')", layout)

        section = read('components/patterns/Section.tsx')
        self.assertIn('data-feature-id={featureId}', section)

        sub_page = read('pages/Subscription.tsx')
        self.assertIn('featureId="subscription-one-click-card"', sub_page)

        wizard = read('components/onboarding/OnboardingWizard.tsx')
        self.assertIn("path: '/subscription'", wizard)
        self.assertIn("onboarding.step4.title", wizard)

        self.assertIn('isFirstInstallRun', whats_new)
        self.assertIn('isFirstInstallRun', layout)

        help_src = read('components/help/HelpCenter.tsx')
        self.assertIn("help.page.subscription.title", help_src)
        self.assertIn("help.page.subscription.description", help_src)

    def test_first_run_wizard_includes_software_language_step(self):
        src = Path(__file__).resolve().parents[1] / 'frontend' / 'src'
        read = lambda rel: (src / rel).read_text(encoding='utf-8')
        wizard = read('components/onboarding/OnboardingWizard.tsx')
        self.assertIn("onboarding.stepLang.title", wizard)
        self.assertIn("onboarding.stepLang.description", wizard)
        self.assertIn("onboarding.stepLang.zh", wizard)
        self.assertIn("onboarding.stepLang.en", wizard)
        self.assertIn("setLang(value)", wizard)
        self.assertIn("aria-pressed={active}", wizard)

        i18n = read('lib/i18n.tsx')
        zh_block, en_block = i18n.split("const en:", 1)
        for key in ('onboarding.stepLang.title', 'onboarding.stepLang.description',
                    'onboarding.stepLang.label', 'onboarding.stepLang.zh', 'onboarding.stepLang.en'):
            self.assertEqual(zh_block.count("'%s':" % key), 1, "zh 缺少 %s" % key)
            self.assertEqual(en_block.count("'%s':" % key), 1, "en 缺少 %s" % key)

    def test_remediation_highlights_and_first_run_shortcuts_wired(self):
        """本次 UI 改造后的 What's New 亮点与首次引导快捷入口契约（锚点、图标、NEW 徽标与中英对称）。"""
        src = Path(__file__).resolve().parents[1] / 'frontend' / 'src'
        read = lambda rel: (src / rel).read_text(encoding='utf-8')

        whats_new = read('lib/whatsNew.ts')
        for fid, target in (
            ('liquid-glass-appearance', 'settings-appearance-card'),
            ('adv-settings-search', 'adv-settings-search-card'),
        ):
            self.assertIn("id: '%s'" % fid, whats_new)
            self.assertIn("targetId: '%s'" % target, whats_new)
        self.assertIn("settingsTab: 'appearance'", whats_new)
        self.assertIn("since: '0.25.0-beta.3'", whats_new)

        dlg = read('components/onboarding/WhatsNewDialog.tsx')
        self.assertIn("kind === 'appearance'", dlg)
        self.assertIn("kind === 'search'", dlg)
        self.assertIn("if (suppressed) clearSpotlight()", dlg)

        layout_src = read('components/layout/AppLayout.tsx')
        self.assertIn("suppressed={Boolean(onboardingOpen || whatsNewOpen)}", layout_src)

        settings_src = read('pages/Settings.tsx')
        self.assertIn('data-feature-id="adv-settings-search-card"', settings_src)
        self.assertIn("hasUnseenSettingsTabFeature('appearance', seenFeatures)", settings_src)

        bg_card = read('components/settings/BackgroundCard.tsx')
        self.assertIn('data-feature-id="settings-appearance-card"', bg_card)

        wizard = read('components/onboarding/OnboardingWizard.tsx')
        for key in ('onboarding.step4.goLogs', 'onboarding.tryMore',
                    'onboarding.tryAppearance', 'onboarding.tryFiles'):
            self.assertIn(key, wizard)
        self.assertIn("goTo('/logs')", wizard)
        self.assertIn("goTo('/settings?tab=appearance')", wizard)
        self.assertIn("goTo('/files')", wizard)

        i18n = read('lib/i18n.tsx')
        zh_block, en_block = i18n.split("const en:", 1)
        for key in ('whatsNew.item.appearance.title', 'whatsNew.item.appearance.desc',
                    'whatsNew.item.advSearch.title', 'whatsNew.item.advSearch.desc',
                    'onboarding.step4.goLogs', 'onboarding.tryMore',
                    'onboarding.tryAppearance', 'onboarding.tryFiles'):
            self.assertEqual(zh_block.count("'%s':" % key), 1, "zh 缺少 %s" % key)
            self.assertEqual(en_block.count("'%s':" % key), 1, "en 缺少 %s" % key)


if __name__ == '__main__':
    unittest.main()
