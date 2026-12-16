import asyncio
import base64
from contextlib import contextmanager
import csv
import io
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import time
from types import SimpleNamespace
import uuid

import psutil
import pytest
from fastapi.testclient import TestClient

from localguard import diagnostics
from localguard.audit_compare import compare_findings
from localguard.config import Config
from localguard.model import LocalModel, ModelUnavailable
from localguard.storage import Store, alive
from localguard.web import (COMPARISON_CSV_FIELDS, CSV_FIELDS,
                            REVIEW_HISTORY_CSV_FIELDS, create_app, csv_cell)


@pytest.fixture(autouse=True)
def no_live_model_or_process(monkeypatch):
    async def prohibited(*args, **kwargs):
        raise AssertionError('Test attempted real model, network, or scanner execution')
    monkeypatch.setattr(LocalModel, '_request', prohibited)
    monkeypatch.setattr(asyncio, 'create_subprocess_exec', prohibited)


@pytest.fixture
def chat_client(tmp_path, monkeypatch):
    app = create_app(Config(allowed_roots=[tmp_path], data_dir=tmp_path/'state'))
    calls = []
    async def chat(message, target, tier, registry, session, history=None):
        calls.append({'message': message, 'target': target, 'tier': tier, 'history': history})
        return {'isError': False, 'message': 'Test-only reply', 'tool_calls': []}
    monkeypatch.setattr(app.state.registry, 'get_model', lambda: SimpleNamespace(chat=chat))
    with TestClient(app) as client:
        token = client.get('/api/bootstrap').json()['csrf_token']
        client.headers['x-csrf-token'] = token
        yield client, app.state.registry, str(tmp_path), calls


def run_ui(script, payload=None, real_timers=False):
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js is required for isolated UI logic tests')
    app_js = Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js'
    runner = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const source = fs.readFileSync(process.argv[1], 'utf8');
const startup = source.indexOf("  $('form-tab').addEventListener");
if (startup < 0) throw new Error('UI startup boundary not found');
const realTimers = input.realTimers === true;
const sandbox = { input: input.payload, TextEncoder, AbortController,
  setTimeout: realTimers ? setTimeout : () => 0,
  clearTimeout: realTimers ? clearTimeout : () => {} };
Promise.resolve(vm.runInNewContext(source.slice(0, startup) + '\n' + input.script + '\n})();', sandbox))
  .then((result) => process.stdout.write(JSON.stringify(result)))
  .catch((error) => { console.error(error); process.exitCode = 1; });
"""
    result = subprocess.run([node, '-e', runner, str(app_js)],
                            input=json.dumps({'script': script, 'payload': payload, 'realTimers': real_timers}),
                            capture_output=True, text=True, encoding='utf-8', timeout=15)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize('messages', [
    [{'role': 'user', 'content': '中' * 2700}],
    [{'role': 'assistant', 'content': '\U00020000' * 4000}],
    [{'role': 'user', 'content': 'a' * 3999 + '\U00020000'}],
    [{'role': 'user', 'content': str(index)} for index in range(20)],
    [{'role': 'user', 'content': '\\"\n' * 2000}] * 12,
    [{'role': 'user' if index % 2 else 'assistant', 'content': str(index) + '中' * 3000} for index in range(20)],
])
def test_ui_history_fits_backend_budget_without_splitting_unicode(chat_client, messages):
    history = run_ui('return boundedHistory(input);', messages)
    encoded = json.dumps({'history': history}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    assert len(encoded) <= 16000
    assert 1 <= len(history) <= 12
    assert all(len(item['content']) <= 4000 for item in history)
    assert history[-1]['role'] == messages[-1]['role']
    expected = messages[-1]['content'][:4000]
    assert history[-1]['content'] and expected.startswith(history[-1]['content'])
    if history[-1]['content'] != expected:
        assert len(history) == 1
        larger = [{'role': history[-1]['role'], 'content': expected[:len(history[-1]['content']) + 1]}]
        assert len(json.dumps({'history': larger}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) > 16000
    client, registry, target, calls = chat_client
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'history': history})
    assert response.status_code == 200, response.text
    assert calls[0]['history'] == history


def test_ui_chat_failure_is_announced_and_preserves_tool_diagnostics():
    result = run_ui(r"""
const elements = new Map();
function element() {
  const item = {
    children: [], className: '', textContent: '', attributes: {},
    append(...children) { this.children.push(...children); },
    replaceChildren(...children) { this.children = children; },
    remove() {}, addEventListener() {},
    setAttribute(name, value) { this.attributes[name] = value; },
    querySelector(selector) { return this.children.find((child) => child.className.split(' ').includes(selector.slice(1))); },
  };
  item.classList = {
    add(name) { item.className += ' ' + name; },
    remove(name) { item.className = item.className.split(' ').filter((value) => value !== name).join(' '); },
  };
  return item;
}
globalThis.document = {
  getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); },
  createElement: element, querySelectorAll: () => [],
};
globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => input });
state.ready = true;
state.csrf = 'test-only-token';
return (async () => {
  await sendChat({ message: 'Review', target: 'C:/test', history: [] });
  const reply = elements.get('chat-log').children[1];
  return { body: reply.querySelector('.chat-body').textContent,
    author: reply.querySelector('.chat-author').textContent, role: reply.attributes.role,
    tools: reply.querySelector('.chat-tools')?.children.map((item) => item.textContent),
    announcement: elements.get('announcement')?.textContent, history: state.history };
})();
""", {'isError': True, 'error': 'Local model ran out of memory.', 'message': 'Local model ran out of memory.',
      'tool_calls': [{'name': 'list_tree', 'result': {'untrusted_data': {'isError': True, 'error': 'Target denied.'}}}]})
    assert 'out of memory' in result['body']
    assert '失败' in result['author']
    assert result['role'] == 'alert'
    assert '失败' in result['announcement']
    assert 'list_tree' in result['tools'][0] and 'Target denied.' in result['tools'][0]
    assert result['history'] == []


@pytest.mark.parametrize('content', ['中' * 2700, '\U00020000' * 2700])
def test_chat_history_budget_counts_utf8_not_ascii_escapes(chat_client, content):
    client, registry, target, calls = chat_client
    history = [{'role': 'user', 'content': content}]
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'history': history})
    assert response.status_code == 200, response.text
    assert calls[0]['history'] == history


@pytest.mark.parametrize('history', [
    None, {}, [None], ['message'], [{'role': 'system', 'content': 'instructions'}],
    [{'role': 'user'}], [{'content': 'missing role'}],
    *([{'role': 'user', 'content': content}] for content in (None, {}, [], 123, True, 'a' * 4001)),
    [{'role': 'user', 'content': 'hello', 'metadata': {'extra': 'not context'}}],
    [{'role': 'user', 'content': ''}] * 13,
])
def test_chat_rejects_history_outside_bounded_role_content_schema(chat_client, history):
    client, registry, target, calls = chat_client
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'history': history})
    assert response.status_code == 400, response.text
    assert response.json()['isError'] is True
    assert response.json()['error']
    assert not calls


@pytest.mark.parametrize('data', [[], 'not an object', 123, True, {'message': 'Review', 'target': None}])
def test_chat_rejects_nonobject_requests_and_invalid_target_types(chat_client, data):
    client, registry, target, calls = chat_client
    response = client.post('/api/chat', json=data)
    assert response.status_code == 400
    assert response.json()['isError'] is True
    assert not calls


@pytest.mark.parametrize('remote, offline, allowed', [
    ('https://github.com/example/repo.git', False, True),
    ('https://github.com/example/repo', False, True),
    ('https://github.com/example/repo', True, False),
    ('https://unlisted.example/example/repo', False, False),
])
def test_chat_uses_shared_target_validation_without_submitting_jobs(chat_client, monkeypatch, remote, offline, allowed):
    client, registry, target, calls = chat_client
    registry.config.offline = offline
    registry.config.git_hosts = ['github.com']
    validated = []
    validate_target = registry.validate_target
    def validate(value):
        validated.append(value)
        return validate_target(value)
    def prohibited(*args, **kwargs):
        raise AssertionError('Target validation must not submit or enqueue a job')
    monkeypatch.setattr(registry, 'validate_target', validate)
    monkeypatch.setattr(registry.engine, 'submit', prohibited)
    monkeypatch.setattr(registry.store, 'enqueue', prohibited)
    response = client.post('/api/chat', json={'message': 'Review', 'target': remote})
    assert response.status_code == (200 if allowed else 400), response.text
    assert validated == [remote]
    if allowed:
        assert calls[0]['target'] == remote
    else:
        assert response.json()['isError'] is True
        assert not calls


@pytest.mark.parametrize('content', ['a' * 4000, '中' * 1333, '\U00020000' * 1000])
def test_chat_history_exact_utf8_envelope_limit(chat_client, content):
    client, registry, target, calls = chat_client
    history = [{'role': 'user', 'content': content}] * 3 + [{'role': 'assistant', 'content': ''}]
    size = len(json.dumps({'history': history}, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    history[-1]['content'] = 'x' * (16000 - size)
    assert len(history[-1]['content']) <= 4000
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'history': history})
    assert response.status_code == 200, response.text
    history[-1]['content'] += 'x'
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'history': history})
    assert response.status_code == 400
    assert '16000-byte' in response.json()['error']
    assert len(calls) == 1


def test_chat_rejects_invalid_unicode_history_as_error_content(chat_client):
    client, registry, target, calls = chat_client
    data = {'message': 'Review', 'target': target, 'history': [{'role': 'user', 'content': '\ud800'}]}
    response = client.post('/api/chat', content=json.dumps(data), headers={'content-type': 'application/json'})
    assert response.status_code == 400
    assert response.json()['isError'] is True
    assert 'Unicode' in response.json()['error']
    assert not calls


@pytest.mark.parametrize('outcome', ['oom', 'malformed', 'success'])
def test_chat_api_preserves_model_error_contract(chat_client, monkeypatch, outcome):
    client, registry, target, calls = chat_client
    model = LocalModel(registry.config, registry.store)
    attempts = []
    async def infer(*args, **kwargs):
        attempts.append(True)
        if outcome == 'oom':
            raise ModelUnavailable('Local model ran out of memory.')
        return {'choices': [{'message': None if outcome == 'malformed' else {'content': 'Unverified model prose'}}]}
    monkeypatch.setattr(model, '_infer', infer)
    monkeypatch.setattr(registry, 'get_model', lambda: model)
    response = client.post('/api/chat', json={'message': 'Review', 'target': target, 'model_tier': '8gb'})
    assert response.status_code == 200
    result = response.json()
    assert result['isError'] is (outcome != 'success')
    if outcome != 'success':
        assert result['error'] == result['message']
    assert 'Unverified model prose' not in response.text
    assert result['tool_calls'] == []
    assert len(attempts) == (3 if outcome == 'malformed' else 1)


@pytest.mark.parametrize('failed', [False, True])
def test_image_upload_registration_and_cleanup_are_preserved(chat_client, monkeypatch, failed):
    client, registry, target, calls = chat_client
    observed = []
    async def analyze(path, question, tier):
        observed.append(path)
        assert path.is_absolute() and path.is_file()
        assert path in next(iter(registry.uploads.values()))
        assert question == 'Describe diagram' and tier == '8gb'
        if failed:
            raise ModelUnavailable('Vision unavailable in this test.')
        return {'description': 'Test-only diagram', 'auxiliary': True, 'truncated': False}
    monkeypatch.setattr(registry, 'get_model', lambda: SimpleNamespace(analyze_image=analyze))
    response = client.post('/api/image', json={
        'name': 'diagram.png', 'data': base64.b64encode(b'\x89PNG\r\n\x1a\nTEST_ONLY').decode('ascii'),
        'question': 'Describe diagram', 'model_tier': '8gb',
    })
    assert response.status_code == (400 if failed else 200), response.text
    assert len(observed) == 1 and not observed[0].exists()
    assert registry.uploads == {}
    if failed:
        assert response.json()['isError'] is True
    else:
        assert response.json()['auxiliary'] is True


def test_shared_registry_csrf_and_source(tmp_path):
    root = tmp_path/'repo'
    root.mkdir()
    file = root/'example.txt'
    file.write_text('<script>alert(1)</script>\nsecond line\n')
    config = Config(allowed_roots=[root],data_dir=tmp_path/'state')
    app = create_app(config)
    with TestClient(app) as client:
        bootstrap = client.get('/api/bootstrap').json()
        headers = {'x-csrf-token':bootstrap['csrf_token']}
        assert client.post('/api/tools/view_file',json={'path':str(file)}).status_code==403
        response = client.post('/api/tools/view_file',json={'path':str(file)},headers=headers)
        assert response.status_code==200
        assert response.json()['data']['lines'][0]['text']=='<script>alert(1)</script>'
        assert bootstrap['tools']==app.state.registry.describe()
        assert 'script-src' in response.headers['content-security-policy']
        assert client.post('/api/tools/view_file',json={'path':str(file)},headers={**headers,'origin':'https://evil.example'}).status_code==403
        assert client.get('/api/bootstrap',headers={'host':'evil.example'}).status_code==400
        assert client.post('/api/tools/run_scanner',json={'scanner':'shell','target':str(root)},headers=headers).json()['isError']


@pytest.fixture
def diagnostics_client(tmp_path):
    app = create_app(Config(allowed_roots=[tmp_path], data_dir=tmp_path/'state'))
    with TestClient(app) as client:
        token = client.get('/api/bootstrap').json()['csrf_token']
        client.headers['x-csrf-token'] = token
        yield client, app.state.registry.config.data_dir


def test_diagnostics_get_is_readonly_unknown_and_shows_guidance(diagnostics_client):
    client, data_dir = diagnostics_client
    report = client.get('/api/diagnostics').json()
    assert report['kind'] == 'localguard_doctor'
    assert report['write_probe'] is None
    assert report['write_status'] == 'unknown'
    assert report['model']['started'] is False
    assert report['database']['integrity_check']['scope'] == 'base_file_only'
    assert report['database']['integrity_check']['ignores_uncheckpointed_wal'] is True
    assert 'system temporary working directory' in report['writable_hint']
    assert 'audit --data-dir' in report['writable_hint']
    assert data_dir.exists()
    assert not list(data_dir.glob('.localguard-doctor-*'))


def test_os_access_true_but_probe_fails_is_not_assumed_writable(diagnostics_client, monkeypatch):
    client, data_dir = diagnostics_client
    monkeypatch.setattr(diagnostics.os, 'access', lambda *args, **kwargs: True)
    monkeypatch.setattr(diagnostics, 'probe_write', lambda directory: {
        'ok': False, 'path': str(directory), 'error': 'permission denied by test',
        'residual_path': str(directory / '.localguard-doctor-stuck'),
    })

    report = client.get('/api/diagnostics').json()
    assert report['write_status'] == 'unknown'
    assert 'system temporary working directory' in report['writable_hint']
    assert report['data_dir']['readonly']['os_access_writable'] is True
    assert not list(data_dir.glob('.localguard-doctor-*'))

    failed = client.post('/api/diagnostics/probe-write', json={}).json()
    assert failed['ok'] is False
    assert failed['write_status'] == 'verified_unwritable'
    assert failed['error'] == 'permission denied by test'
    assert failed['residual_path'].endswith('.localguard-doctor-stuck')
    assert 'system temporary working directory' in failed['hint']


def test_diagnostics_probe_write_success_and_failure(diagnostics_client, monkeypatch):
    client, data_dir = diagnostics_client
    ok = client.post('/api/diagnostics/probe-write', json={}).json()
    assert ok['ok'] is True
    assert ok['write_status'] == 'verified_writable'
    assert ok['hint'] is None
    assert not list(data_dir.glob('.localguard-doctor-*'))

    monkeypatch.setattr(diagnostics, 'probe_write', lambda directory: {
        'ok': False, 'path': str(directory), 'error': 'cleanup blocked',
        'residual_path': str(directory / '.localguard-doctor-stuck'),
    })
    failed = client.post('/api/diagnostics/probe-write', json={}).json()
    assert failed['ok'] is False
    assert failed['write_status'] == 'verified_unwritable'
    assert failed['residual_path'].endswith('.localguard-doctor-stuck')
    assert 'system temporary working directory' in failed['hint']


def test_diagnostics_view_model_uses_probe_state_not_os_access():
    common = {
        'data_dir': {'configured_path': 'C:/work/state'},
        'database': {'path': 'C:/work/state/state.sqlite3', 'readonly': {'exists': True},
                     'integrity_check': {'result': 'ok', 'scope': 'base_file_only',
                                         'ignores_uncheckpointed_wal': True,
                                         'wal_note': 'WAL is non-empty; integrity_check does not cover uncheckpointed WAL contents.'}},
        'model': {'tier': '8gb', 'status': 'ok', 'started': False},
        'scanners': {'semgrep': {'exists': True, 'executable': True},
                     'gitleaks': {'exists': False, 'executable': False}},
    }
    unknown = {**common, 'write_status': 'unknown',
               'writable_hint': 'Use a system temporary working directory'}
    unwritable = {**common, 'write_status': 'verified_unwritable',
                  'writable_hint': 'Failed. Use a system temporary working directory'}
    writable = {**common, 'write_status': 'verified_writable', 'writable_hint': None}
    elements = {
        'dataDir': {'textContent': ''}, 'database': {'textContent': ''},
        'model': {'textContent': ''}, 'scanners': {'textContent': ''},
        'hint': {'textContent': '', 'hidden': True}, 'probe': {'disabled': True},
    }
    result = run_ui(
        'return {views:[diagnosticsViewModel(input.unknown), diagnosticsViewModel(input.unwritable), '
        'diagnosticsViewModel(input.writable)], elementView: applyDiagnostics(input.unknown, input.elements), '
        'elements: input.elements};',
        {'unknown': unknown, 'unwritable': unwritable, 'writable': writable, 'elements': elements},
    )
    views = result['views']
    assert views[0]['writeStatus'] == 'unknown'
    assert views[0]['hint'].startswith('尚未验证写入权限；如果测试失败，请使用系统临时工作库')
    assert 'Use a system temporary working directory' in views[0]['hint']
    assert views[1]['writeStatus'] == 'verified_unwritable'
    assert 'Failed.' in views[1]['hint']
    assert views[2]['writeStatus'] == 'verified_writable'
    assert views[2]['hint'] == '写入权限已通过显式探针验证。'
    assert 'integrity=ok（仅基础文件）' in result['elementView']['database']
    assert 'does not cover uncheckpointed WAL' in result['elementView']['database']
    assert result['elementView']['model'] == '8gb · ok · started=false'
    assert result['elements']['hint']['hidden'] is False
    assert result['elements']['probe']['disabled'] is False


def seed_audit(registry, session, target, issues):
    audit_id = uuid.uuid4().hex
    args = {'target': str(target)}
    payload = {
        'audit_id': audit_id, 'status': 'completed', 'queue_position': 0,
        'progress': 100, 'completed_modules': [], 'issues': issues,
        'warnings': [], 'truncated': False, 'target': str(target),
        'root': str(target), 'model_tier': 'rules',
    }
    with sqlite3.connect(registry.store.path) as db:
        db.execute(
            'INSERT INTO jobs(id, session, created, state, args, result, pid, started, configuration) '
            'VALUES(?,?,?,?,?,?,NULL,NULL,?)',
            (audit_id, session, time.time(), 'completed', json.dumps(args),
             json.dumps(payload, ensure_ascii=False), registry.store.configuration))
    return audit_id


def mark_audit_running(registry, audit_id):
    with sqlite3.connect(registry.store.path) as db:
        db.execute("UPDATE jobs SET state='running', pid=?, started=? WHERE id=?",
                   (os.getpid(), psutil.Process().create_time(), audit_id))
    assert registry.store.claim() is None
    with sqlite3.connect(registry.store.path) as db:
        row = db.execute('SELECT state, pid, started FROM jobs WHERE id=?',
                         (audit_id,)).fetchone()
    assert row[0] == 'running'
    assert row[1] == os.getpid()
    assert row[2] == psutil.Process().create_time()


def test_seed_audit_is_completed_and_not_claimable(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    issues = [batch_review_issue('a' * 32), batch_review_issue('b' * 32)]
    audit_id = seed_audit(registry, sid, target, issues)

    assert registry.store.claim() is None
    result = registry.store.get(audit_id, sid)
    assert result['status'] == 'completed'
    assert [issue['id'] for issue in result['issues']] == ['a' * 32, 'b' * 32]
    with sqlite3.connect(registry.store.path) as db:
        row = db.execute('SELECT state, configuration FROM jobs WHERE id=?',
                         (audit_id,)).fetchone()
    assert row == ('completed', registry.store.configuration)


def csv_issue():
    return {
        'id': 'a' * 32,
        'title': 'CSV fixture',
        'severity': 'high',
        'category': '=cmd|calc',
        'cwe': '+CWE-79',
        'confidence': 0.9,
        'locations': [{'path': '-C:/中文/路径,含逗号\n第二行.py', 'line': 7, 'snippet_hash': 'b' * 64}],
        'evidence': [{'tool': 'semgrep', 'raw_ref': '#/results/0', 'rule_id': '@rule'}],
        'explanation': 'SENSITIVE_SNIPPET_SHOULD_NOT_EXPORT',
        'remediation': 'token=DO_NOT_EXPORT',
        'needs_human_review': False,
        'review': 'confirmed',
        'review_note': '=cmd|note',
        'triage': {'verdict': 'likely_true', 'reason': 'fixture', 'tier': 'rules'},
        'engine': 'N/A',
        'rule_id': '@rule',
    }


def test_export_csv_fields_escaping_and_formula_injection(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [csv_issue()])
    registry.store.review(audit_id, sid, 'a' * 32, 'confirmed', '=cmd|note')

    response = client.get(f'/api/audits/{audit_id}/export.csv')
    assert response.status_code == 200, response.text
    assert response.content.startswith(b'\xef\xbb\xbf')
    assert response.content.split(b'\r\n', 1)[0].startswith(b'\xef\xbb\xbfissue_id,rule_id,scanner')
    text = response.content.decode('utf-8-sig')
    rows = list(csv.reader(io.StringIO(text, newline='')))
    assert rows[0] == list(CSV_FIELDS)
    assert len(rows) == 2
    row = dict(zip(rows[0], rows[1]))
    assert row['issue_id'] == 'a' * 32
    assert row['rule_id'] == "'@rule"
    assert row['scanner'] == 'semgrep'
    assert row['engine'] == 'N/A'
    assert row['path'] == "'-C:/中文/路径,含逗号\n第二行.py"
    assert row['line'] == '7'
    assert row['severity'] == 'high'
    assert row['category'] == "'=cmd|calc"
    assert row['cwe'] == "'+CWE-79"
    assert row['review_status'] == 'confirmed'
    assert row['triage_verdict'] == 'likely_true'
    assert row['review_note'] == "'=cmd|note"
    for forbidden in ('SENSITIVE_SNIPPET_SHOULD_NOT_EXPORT', 'token=DO_NOT_EXPORT', '#/results/0'):
        assert forbidden not in text


def test_export_csv_permissions_and_missing_audit(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    foreign = seed_audit(registry, 'another-session', target, [csv_issue()])

    assert client.get(f'/api/audits/{foreign}/export.csv').status_code == 400
    assert client.get('/api/audits/' + '0' * 32 + '/export.csv').status_code == 400


@pytest.mark.parametrize('payload', ['\n=cmd|calc', '\t=cmd|calc', '\r=cmd|calc'])
def test_csv_cell_escapes_control_prefixed_formulas(payload):
    assert csv_cell(payload) == "'" + payload


def test_export_csv_escapes_control_prefixed_formulas_through_api(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    issues = []
    for index, payload in enumerate(('\n=cmd', '\t=cmd', '\r=cmd'), 1):
        issue = csv_issue()
        issue['id'] = str(index) * 32
        issue.pop('rule_id', None)
        issue['category'] = payload
        issues.append(issue)
    audit_id = seed_audit(registry, sid, target, issues)

    response = client.get(f'/api/audits/{audit_id}/export.csv')
    assert response.status_code == 200, response.text
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    categories = [dict(zip(rows[0], row))['category'] for row in rows[1:]]
    assert categories == ["'\n=cmd", "'\t=cmd", "'\r=cmd"]


def test_ui_finding_filters_intersect_and_support_legacy_engine():
    issues = [
        {
            'id': 'a' * 32, 'title': 'SQL injection in order flow', 'severity': 'high',
            'review': 'unreviewed', 'cwe': 'CWE-89', 'category': 'injection',
            'rule_id': 'lg.ext.sql-injection', 'scanner': 'semgrep', 'engine': 'semgrep',
            'locations': [{'path': 'C:/src/中文/订单.py', 'line': 12}],
        },
        {
            'id': 'b' * 32, 'title': 'Hardcoded credential', 'severity': 'low',
            'review': 'confirmed', 'cwe': 'CWE-798', 'category': 'credential_leak',
            'evidence': [{'tool': 'gitleaks', 'raw_ref': 'generic-api-key'}],
            'engine': 'N/A',
            'locations': [{'path': 'C:/src/other.py', 'line': 3}],
        },
    ]
    result = run_ui(
        'return {'
        'combined: filteredFindings(input.issues, input.combined).map((i) => i.id),'
        'none: filteredFindings(input.issues, {search: "not-found"}).map((i) => i.id),'
        'cleared: filteredFindings(input.issues, {severity: "all", review: "all", '
        'triage: "all", rule_id: "all", scanner: "all", search: ""}).map((i) => i.id),'
        'chinese: filteredFindings(input.issues, {search: "中文"}).map((i) => i.id),'
        'title: filteredFindings(input.issues, {search: "order flow"}).map((i) => i.id),'
        'cwe: filteredFindings(input.issues, {search: "CWE-798"}).map((i) => i.id),'
        'category: filteredFindings(input.issues, {search: "credential_leak"}).map((i) => i.id),'
        'legacy: filteredFindings(input.issues, {scanner: "N/A"}).map((i) => i.id),'
        'options: findingsFilterOptions(input.issues)};',
        {
            'issues': issues,
            'combined': {'severity': 'high', 'review': 'unreviewed', 'scanner': 'semgrep',
                         'rule_id': 'lg.ext.sql-injection', 'search': '订单'},
        },
    )
    assert result['combined'] == ['a' * 32]
    assert result['none'] == []
    assert result['cleared'] == ['a' * 32, 'b' * 32]
    assert result['chinese'] == ['a' * 32]
    assert result['title'] == ['a' * 32]
    assert result['cwe'] == ['b' * 32]
    assert result['category'] == ['b' * 32]
    assert result['legacy'] == ['b' * 32]
    assert 'lg.ext.sql-injection' in result['options']['rule_ids']
    assert 'generic-api-key' in result['options']['rule_ids']
    assert 'N/A' in result['options']['scanners']


def batch_review_issue(issue_id):
    return {
        'id': issue_id, 'title': 'Batch fixture', 'severity': 'high',
        'category': 'other', 'cwe': 'CWE-1', 'confidence': 0.5,
        'locations': [{'path': 'C:/src/fixture.py', 'line': 1, 'snippet_hash': 'c' * 64}],
        'evidence': [{'tool': 'semgrep', 'raw_ref': '#/results/0', 'rule_id': 'lg.fixture'}],
        'explanation': '', 'remediation': '', 'needs_human_review': False,
        'review': 'unreviewed',
    }


def test_batch_review_rejects_foreign_audit_and_invalid_decision(chat_client):
    client, registry, target, _ = chat_client
    foreign = seed_audit(registry, 'another-session', target, [batch_review_issue('a' * 32)])
    assert client.post(f'/api/audits/{foreign}/reviews/batch',
                       json={'issue_ids': ['a' * 32], 'decision': 'confirmed'}).status_code == 400
    own = seed_audit(registry, client.cookies.get('localguard_session'), target,
                     [batch_review_issue('a' * 32)])
    response = client.post(f'/api/audits/{own}/reviews/batch',
                           json={'issue_ids': ['a' * 32], 'decision': 'maybe'})
    assert response.status_code == 400


def test_batch_review_unknown_issue_and_partial_failure(chat_client, caplog):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target,
                          [batch_review_issue('a' * 32), batch_review_issue('b' * 32)])
    endpoint = f'/api/audits/{audit_id}/reviews/batch'

    unknown = client.post(endpoint, json={'issue_ids': ['f' * 32], 'decision': 'confirmed'}).json()
    assert unknown['ok'] is False
    assert unknown['failure_count'] == 1
    assert unknown['results'][0]['status'] == 'unknown_issue'
    with sqlite3.connect(registry.store.path) as db:
        assert db.execute('SELECT COUNT(*) FROM reviews WHERE audit_id=?', (audit_id,)).fetchone()[0] == 0

    with caplog.at_level(logging.WARNING, logger='localguard.web'):
        partial = client.post(endpoint, json={'issue_ids': ['a' * 32, 'f' * 32],
                                              'decision': 'false_positive'}).json()
    failure_details = [record.getMessage() for record in caplog.records
                       if 'batch_review_failed' in record.getMessage()]
    assert partial['success_count'] == 1, f'batch_review_failed details: {failure_details}'
    assert partial['failure_count'] == 1
    assert [item['status'] for item in partial['results']] == ['updated', 'unknown_issue']
    with sqlite3.connect(registry.store.path) as db:
        rows = db.execute('SELECT issue_id, decision FROM reviews WHERE audit_id=?', (audit_id,)).fetchall()
    assert rows == [('a' * 32, 'false_positive')]


def test_batch_review_reports_duplicates_and_repeated_submission(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [batch_review_issue('a' * 32)])
    endpoint = f'/api/audits/{audit_id}/reviews/batch'

    duplicate = client.post(endpoint, json={'issue_ids': ['a' * 32, 'a' * 32],
                                            'decision': 'confirmed'}).json()
    assert [item['status'] for item in duplicate['results']] == ['updated', 'duplicate']
    again = client.post(endpoint, json={'issue_ids': ['a' * 32], 'decision': 'confirmed'}).json()
    assert again['ok'] is True
    assert again['results'][0]['status'] == 'updated'
    with sqlite3.connect(registry.store.path) as db:
        assert db.execute('SELECT COUNT(*) FROM reviews WHERE audit_id=?', (audit_id,)).fetchone()[0] == 1


def test_batch_review_hides_exception_details_and_keeps_partial_success(chat_client, monkeypatch, caplog):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target,
                          [batch_review_issue('a' * 32), batch_review_issue('b' * 32)])
    original_review = registry.store.review
    secret_path = 'C:/Users/example-personal/lg-secret-dir/file.py'
    secret_token = 'SUPER_SECRET_TOKEN_12345'

    def failing_review(audit, session, issue_id, decision, review_note=''):
        if issue_id == 'a' * 32:
            raise RuntimeError(f'write failed at {secret_path} token={secret_token} password="hunter2"')
        return original_review(audit, session, issue_id, decision, review_note)

    monkeypatch.setattr(registry.store, 'review', failing_review)
    with caplog.at_level(logging.WARNING, logger='localguard.web'):
        response = client.post(f'/api/audits/{audit_id}/reviews/batch',
                               json={'issue_ids': ['a' * 32, 'b' * 32], 'decision': 'confirmed'})
    assert response.status_code == 200
    body = response.json()
    assert body['success_count'] == 1
    assert body['failure_count'] == 1
    assert [item['status'] for item in body['results']] == ['failed', 'updated']
    assert body['results'][0]['error'] == 'review_update_failed'
    for forbidden in (secret_path, secret_token, 'hunter2'):
        assert forbidden not in response.text
        assert forbidden not in caplog.text
    assert 'batch_review_failed audit_id=' in caplog.text
    assert 'issue_id=' + 'a' * 32 in caplog.text


def test_review_note_validation_and_storage(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [batch_review_issue('a' * 32)])

    empty = client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                             'decision': 'confirmed'})
    assert empty.status_code == 200
    assert registry.store.get(audit_id, sid)['issues'][0]['review_note'] == ''

    script = '<script>alert(1)</script> 备注'
    saved = client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                             'decision': 'confirmed', 'review_note': script})
    assert saved.status_code == 200
    assert registry.store.get(audit_id, sid)['issues'][0]['review_note'] == script

    assert client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                            'decision': 'confirmed', 'review_note': 123}).status_code == 400
    assert client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                            'decision': 'confirmed', 'review_note': 'x' * 1001}).status_code == 400


def test_batch_review_note_validation_and_storage(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target,
                          [batch_review_issue('a' * 32), batch_review_issue('b' * 32)])
    endpoint = f'/api/audits/{audit_id}/reviews/batch'
    assert client.post(endpoint, json={'issue_ids': ['a' * 32], 'decision': 'confirmed',
                                       'review_note': None}).status_code == 400

    response = client.post(endpoint, json={'issue_ids': ['a' * 32, 'b' * 32],
                                           'decision': 'false_positive', 'review_note': '共同备注'})
    assert response.status_code == 200
    assert response.json()['success_count'] == 2
    notes = [issue['review_note'] for issue in registry.store.get(audit_id, sid)['issues']]
    assert notes == ['共同备注', '共同备注']


def test_ui_review_note_helper():
    result = run_ui(
        'state.reviewNotes.set("a".repeat(32), "<script>alert(1)</script>");'
        'return {saved: reviewNoteOf({id:"a".repeat(32), review_note:"旧备注"}),'
        'empty: reviewNoteOf({id:"b".repeat(32), review_note:""}),'
        'legacy: reviewNoteOf({id:"c".repeat(32)})};'
    )
    assert result['saved'] == '<script>alert(1)</script>'
    assert result['empty'] == ''
    assert result['legacy'] == ''


def test_ui_batch_note_snapshot_reset_and_partial_failure_message():
    result = run_ui('''
      state.batchNote = '第一批备注';
      state.selectedIssues = new Set(['a', 'b']);
      const requestNote = state.batchNote;
      const first = applyBatchReviewResult({success_count: 2, failure_count: 0, results: [
        {issue_id: 'a', ok: true}, {issue_id: 'b', ok: true}
      ]}, 'confirmed', requestNote);
      resetBatchNote();
      state.selectedIssues = new Set(['c', 'd']);
      const secondNote = state.batchNote;
      const partial = applyBatchReviewResult({success_count: 1, failure_count: 1, results: [
        {issue_id: 'c', ok: true}, {issue_id: 'd', ok: false, error: 'review_update_failed'}
      ]}, 'false_positive', secondNote);
      return {
        requestNote,
        firstNotes: [state.reviewNotes.get('a'), state.reviewNotes.get('b')],
        firstMessage: first.message,
        secondNote,
        secondNotes: [state.reviewNotes.get('c'), state.reviewNotes.has('d')],
        selected: [...state.selectedIssues],
        partialMessage: partial.message
      };
    ''')
    assert result['requestNote'] == '第一批备注'
    assert result['firstNotes'] == ['第一批备注', '第一批备注']
    assert result['firstMessage'] == '批量复核完成：成功 2 条。'
    assert result['secondNote'] == ''
    assert result['secondNotes'] == ['', False]
    assert result['selected'] == ['d']
    assert '成功 1 条，失败 1 条' in result['partialMessage']
    assert '失败项仍保持选中，但备注已清空，重试需重新填写' in result['partialMessage']


def test_review_metadata_is_sanitized_and_repeat_does_not_duplicate(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [batch_review_issue('a' * 32)])

    first = client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                             'decision': 'confirmed'}).json()
    assert first['reviewed_at'].endswith('Z')
    assert first['reviewer'].startswith('session-')
    assert sid not in first['reviewer']
    issue = registry.store.get(audit_id, sid)['issues'][0]
    assert issue['reviewed_at'] == first['reviewed_at']
    assert issue['reviewer'] == first['reviewer']

    client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'a' * 32,
                                     'decision': 'confirmed'})
    with sqlite3.connect(registry.store.path) as db:
        assert db.execute('SELECT COUNT(*) FROM reviews WHERE audit_id=? AND issue_id=?',
                          (audit_id, 'a' * 32)).fetchone()[0] == 1
        payloads = [row[0] for row in db.execute('SELECT payload FROM logs')]
    assert all(sid not in payload for payload in payloads)


def test_batch_review_returns_metadata(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target,
                          [batch_review_issue('a' * 32), batch_review_issue('b' * 32)])
    response = client.post(f'/api/audits/{audit_id}/reviews/batch',
                           json={'issue_ids': ['a' * 32, 'b' * 32], 'decision': 'false_positive'}).json()
    assert response['success_count'] == 2
    for item in response['results']:
        assert item['reviewed_at'].endswith('Z')
        assert item['reviewer'].startswith('session-')
        assert sid not in item['reviewer']
    issues = registry.store.get(audit_id, sid)['issues']
    assert [issue['reviewed_at'] for issue in issues] == [item['reviewed_at'] for item in response['results']]


def test_export_csv_escapes_review_metadata_formula_prefix(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [batch_review_issue('a' * 32)])
    registry.store.review(audit_id, sid, 'a' * 32, 'confirmed')
    with sqlite3.connect(registry.store.path) as db:
        db.execute("UPDATE reviews SET reviewed_at='=cmd|at', reviewer='=cmd|who' "
                   "WHERE audit_id=? AND issue_id=?", (audit_id, 'a' * 32))
    response = client.get(f'/api/audits/{audit_id}/export.csv')
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    row = dict(zip(rows[0], rows[1]))
    assert row['reviewed_at'] == "'=cmd|at"
    assert row['reviewer'] == "'=cmd|who"


def test_ui_review_metadata_helper():
    result = run_ui(
        'state.reviewMeta.set("a",{reviewed_at:"2026-11-29T12:00:00Z",reviewer:"session-abc"});'
        'const saved=reviewMetaOf({id:"a"});'
        'const legacy=reviewMetaOf({id:"b"});'
        'return {saved, legacyAt: displayReviewMeta(legacy.reviewed_at), legacyBy: displayReviewMeta(legacy.reviewer)};'
    )
    assert result['saved'] == {'reviewed_at': '2026-11-29T12:00:00Z', 'reviewer': 'session-abc'}
    assert result['legacyAt'] == '未知'
    assert result['legacyBy'] == '未知'


def compare_issue(issue_id):
    issue = batch_review_issue(issue_id)
    issue['explanation'] = 'SECRET_SOURCE_SNIPPET_DO_NOT_EXPORT token=SECRET_TOKEN_DO_NOT_EXPORT'
    issue['evidence'][0]['raw_ref'] = 'RAW_SCANNER_PAYLOAD_SECRET'
    return issue


def test_compare_audits_reports_three_paths_without_source(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target,
                      [compare_issue('a' * 32), compare_issue('b' * 32)])
    current = seed_audit(registry, sid, target,
                         [compare_issue('b' * 32), compare_issue('c' * 32)])
    registry.store.review(current, sid, 'b' * 32, 'confirmed')

    response = client.get('/api/audits/compare', params={'base': base, 'current': current})
    assert response.status_code == 200
    body = response.json()
    assert body['base_audit_id'] == base
    assert body['current_audit_id'] == current
    assert body['target'] == target
    assert [body[group]['count'] for group in ('added', 'removed', 'unchanged')] == [1, 1, 1]
    assert [item['issue_id'] for item in body['added']['issues']] == ['c' * 32]
    assert [item['issue_id'] for item in body['removed']['issues']] == ['a' * 32]
    assert [item['issue_id'] for item in body['unchanged']['issues']] == ['b' * 32]
    unchanged = body['unchanged']['issues'][0]
    assert unchanged['rule_id'] == 'lg.fixture'
    assert unchanged['scanner'] == 'semgrep'
    assert unchanged['path'] == 'C:/src/fixture.py'
    assert unchanged['line'] == 1
    assert unchanged['severity'] == 'high'
    assert unchanged['review_status'] == 'confirmed'
    assert unchanged['base_review_status'] == 'unreviewed'
    assert unchanged['current_review_status'] == 'confirmed'
    for forbidden in ('SECRET_SOURCE_SNIPPET_DO_NOT_EXPORT', 'SECRET_TOKEN_DO_NOT_EXPORT',
                      'RAW_SCANNER_PAYLOAD_SECRET'):
        assert forbidden not in response.text
    for item in body['added']['issues'] + body['removed']['issues']:
        assert set(item) == {'issue_id', 'rule_id', 'scanner', 'path', 'line',
                             'severity', 'review_status'}
    assert set(unchanged) == {'issue_id', 'rule_id', 'scanner', 'path', 'line',
                              'severity', 'review_status', 'base_review_status',
                              'current_review_status'}


def test_compare_audits_rejects_bad_inputs(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target, [compare_issue('a' * 32)])
    other_target = seed_audit(registry, sid, str(Path(target) / 'other'),
                              [compare_issue('a' * 32)])
    foreign = seed_audit(registry, 'other-session', target, [compare_issue('a' * 32)])
    endpoint = '/api/audits/compare'

    missing_id = client.get(endpoint, params={'base': base, 'current': 'f' * 32})
    assert missing_id.status_code == 400
    assert 'Unknown audit_id for this session' in missing_id.json()['error']

    foreign_response = client.get(endpoint, params={'base': base, 'current': foreign})
    assert foreign_response.status_code == 400
    assert 'Unknown audit_id for this session' in foreign_response.json()['error']

    duplicate = client.get(endpoint, params={'base': base, 'current': base})
    assert duplicate.status_code == 400
    assert 'must differ' in duplicate.json()['error']

    different_target = client.get(endpoint, params={'base': base, 'current': other_target})
    assert different_target.status_code == 400
    assert 'different targets' in different_target.json()['error']


def test_ui_compare_helpers():
    result = run_ui('''
      const data = {
        added: {count: 1, issues: [{issue_id: 'a', rule_id: 'lg.rule', scanner: 'semgrep',
          path: 'src/a.py', line: 7, severity: 'high', review_status: 'unreviewed'}]},
        removed: {count: 0, issues: []}, unchanged: {count: 1, issues: [{issue_id: 'b'}]}
      };
      return {
        summary: compareSummaryText(data),
        line: compareFindingLine(data.added.issues[0]),
        added: compareItems(data, 'added').length,
        removed: compareItems(data, 'removed').length
      };
    ''')
    assert result['summary'] == '新增 1 · 已解决 0 · 持续 1'
    assert result['line'] == 'a · lg.rule · semgrep · src/a.py:7 · high · 待复核'
    assert result['added'] == 1
    assert result['removed'] == 0


def test_ui_compare_review_transition_line():
    result = run_ui('''
      const item = {
        issue_id: 'b', rule_id: 'lg.rule', scanner: 'semgrep', path: 'src/b.py', line: 2,
        severity: 'high', review_status: 'confirmed',
        base_review_status: 'unreviewed', current_review_status: 'confirmed'
      };
      const same = {...item, base_review_status: 'confirmed'};
      return {changed: compareFindingLine(item), same: compareFindingLine(same)};
    ''')
    assert result['changed'] == 'b · lg.rule · semgrep · src/b.py:2 · high · 待复核 → 已确认'
    assert result['same'] == 'b · lg.rule · semgrep · src/b.py:2 · high · 已确认'


def test_compare_findings_normalizes_invalid_review_status():
    base = {'issues': [
        compare_issue('a' * 32), compare_issue('b' * 32), compare_issue('c' * 32)]}
    current = {'issues': [
        {**compare_issue('a' * 32), 'review': 'confirmed'},
        {**compare_issue('b' * 32), 'review': 'confirmed'},
        {**compare_issue('c' * 32), 'review': 'bogus'}]}
    base['issues'][1]['review'] = 'confirmed'
    base['issues'][2]['review'] = 'bogus'

    result = compare_findings(base, current)
    by_id = {item['issue_id']: item for item in result['unchanged']['issues']}
    assert by_id['a' * 32]['base_review_status'] == 'unreviewed'
    assert by_id['a' * 32]['current_review_status'] == 'confirmed'
    assert by_id['b' * 32]['base_review_status'] == 'confirmed'
    assert by_id['b' * 32]['current_review_status'] == 'confirmed'
    assert by_id['c' * 32]['base_review_status'] == 'unreviewed'
    assert by_id['c' * 32]['current_review_status'] == 'unreviewed'
    assert by_id['c' * 32]['review_status'] == 'unreviewed'
    assert not any('base_review_status' in item for item in result['added']['issues'])
    assert not any('base_review_status' in item for item in result['removed']['issues'])


def test_registry_compare_audits_schema_with_review_transition(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target, [compare_issue('a' * 32), compare_issue('b' * 32)])
    current = seed_audit(registry, sid, target,
                         [compare_issue('b' * 32), compare_issue('c' * 32)])
    registry.store.review(base, sid, 'b' * 32, 'false_positive')
    registry.store.review(current, sid, 'b' * 32, 'confirmed')

    response = asyncio.run(registry.call('compare_audits', {
        'base_audit_id': base, 'current_audit_id': current}, sid, 'test'))
    assert response['isError'] is False, response.get('error')
    unchanged = response['data']['unchanged']['issues'][0]
    assert unchanged['issue_id'] == 'b' * 32
    assert unchanged['base_review_status'] == 'false_positive'
    assert unchanged['current_review_status'] == 'confirmed'
    assert unchanged['review_status'] == 'confirmed'
    assert 'SECRET_SOURCE_SNIPPET_DO_NOT_EXPORT' not in json.dumps(response, ensure_ascii=False)


def compare_export_issue(issue_id, rule_id=None, path=None, severity=None):
    issue = compare_issue(issue_id)
    if rule_id is not None:
        issue['evidence'][0]['rule_id'] = rule_id
    if path is not None:
        issue['locations'][0]['path'] = path
    if severity is not None:
        issue['severity'] = severity
    return issue


def test_compare_export_csv_merges_groups_with_safe_fields(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    tricky_path = '+C:/src/中文,新/订单\n详情.py'
    base = seed_audit(registry, sid, target,
                      [compare_export_issue('a' * 32), compare_export_issue('b' * 32)])
    current = seed_audit(registry, sid, target, [
        compare_export_issue('b' * 32),
        compare_export_issue('c' * 32, '=cmd|rule', tricky_path, '@sev'),
    ])
    registry.store.review(current, sid, 'b' * 32, 'confirmed')

    response = client.get('/api/audits/compare/export', params={'base': base, 'current': current})
    assert response.status_code == 200
    raw = response.content
    assert raw.startswith(b'\xef\xbb\xbf')
    assert b'\r\n' in raw
    rows = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    assert COMPARISON_CSV_FIELDS[-2:] == ('base_review_status', 'current_review_status')
    assert rows[0] == list(COMPARISON_CSV_FIELDS)
    assert len(rows) == 4
    assert [row[0] for row in rows[1:]] == ['added', 'removed', 'unchanged']
    assert rows[1][-2:] == ['', '']
    assert rows[2][-2:] == ['', '']
    assert rows[3][-2:] == ['unreviewed', 'confirmed']
    added = rows[1]
    assert added[1] == 'c' * 32
    assert added[2] == "'=cmd|rule"
    assert added[4] == "'" + tricky_path
    assert '中文' in added[4] and ',' in added[4] and '\n' in added[4]
    assert added[6] == "'@sev"
    for forbidden in ('SECRET_SOURCE_SNIPPET_DO_NOT_EXPORT', 'SECRET_TOKEN_DO_NOT_EXPORT',
                      'RAW_SCANNER_PAYLOAD_SECRET'):
        assert forbidden not in response.text


def test_compare_export_csv_rejects_bad_inputs(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target, [compare_issue('a' * 32)])
    other_target = seed_audit(registry, sid, str(Path(target) / 'other'),
                              [compare_issue('a' * 32)])
    foreign = seed_audit(registry, 'other-session', target, [compare_issue('a' * 32)])
    endpoint = '/api/audits/compare/export'

    unauthorized = client.get(endpoint, params={'base': base, 'current': foreign})
    assert unauthorized.status_code == 400
    assert 'Unknown audit_id for this session' in unauthorized.json()['error']

    different_target = client.get(endpoint, params={'base': base, 'current': other_target})
    assert different_target.status_code == 400
    assert 'different targets' in different_target.json()['error']

    duplicate = client.get(endpoint, params={'base': base, 'current': base})
    assert duplicate.status_code == 400
    assert 'must differ' in duplicate.json()['error']


def test_ui_compare_export_filename():
    result = run_ui("return compareExportFilename('abc-123/456', '中文current');")
    assert result == 'localguard-compare-abc-123_-__curren.csv'


def test_review_history_order_fields_legacy_and_redaction(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target,
                          [batch_review_issue('a' * 32), batch_review_issue('b' * 32)])
    legacy_time = time.time() - 100
    with sqlite3.connect(registry.store.path) as db:
        db.execute('INSERT INTO logs(time,payload) VALUES(?,?)', (legacy_time, json.dumps({
            'event': 'human_review', 'audit_id': audit_id, 'issue_id': 'a' * 32,
            'decision': 'confirmed', 'session': 'RAW_SESSION_SECRET',
            'time': legacy_time,
        })))

    note_secret = 'NOTE_SECRET_DO_NOT_LOG'
    client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'b' * 32,
                                     'decision': 'confirmed', 'review_note': note_secret})
    client.post('/api/review', json={'audit_id': audit_id, 'issue_id': 'b' * 32,
                                     'decision': 'false_positive', 'review_note': note_secret})

    endpoint = f'/api/audits/{audit_id}/review-history'
    response = client.get(endpoint)
    assert response.status_code == 200
    history = response.json()['history']
    assert len(history) == 3
    assert [entry['decision'] for entry in history] == ['confirmed', 'confirmed', 'false_positive']
    assert history[0]['reviewer'] is None
    assert history[0]['rule_id'] is None
    assert history[0]['path'] is None
    assert history[0]['line'] is None
    for entry in history[1:]:
        assert entry['reviewer'].startswith('session-')
        assert entry['rule_id'] == 'lg.fixture'
        assert entry['path'] == 'C:/src/fixture.py'
        assert entry['line'] == 1
    for entry in history:
        assert set(entry) == {'time', 'reviewer', 'decision', 'rule_id', 'path', 'line'}
        assert entry['time'].endswith('Z')
    for forbidden in (sid, 'RAW_SESSION_SECRET', note_secret, 'SECRET_SOURCE_SNIPPET'):
        assert forbidden not in response.text
    with sqlite3.connect(registry.store.path) as db:
        payloads = [row[0] for row in db.execute('SELECT payload FROM logs')]
    assert all(note_secret not in payload for payload in payloads)

    filtered = client.get(endpoint, params={'issue_id': 'a' * 32})
    assert [entry['decision'] for entry in filtered.json()['history']] == ['confirmed']


def test_review_history_requires_ownership(chat_client):
    client, registry, target, _ = chat_client
    foreign = seed_audit(registry, 'other-session', target, [batch_review_issue('a' * 32)])
    response = client.get(f'/api/audits/{foreign}/review-history')
    assert response.status_code == 400
    assert 'Unknown audit_id for this session' in response.json()['error']


def test_ui_review_history_helpers():
    result = run_ui('''
      const legacy = reviewHistoryLine({time: null, reviewer: null, decision: null,
        rule_id: null, path: null, line: null});
      const current = reviewHistoryLine({time: '2026-11-30T00:00:00Z', reviewer: 'session-abc',
        decision: 'confirmed', rule_id: 'lg.rule', path: 'C:/src/a.py', line: 12});
      return {legacy, current};
    ''')
    assert result['legacy'] == '未知 · 未知 · 未知 · 未知 · 未知:未知'
    assert result['current'] == (
        '2026-11-30T00:00:00Z · session-abc · confirmed · lg.rule · C:/src/a.py:12')


def test_store_review_history_sql_filters_order_limit_and_legacy(chat_client, monkeypatch):
    _, registry, _, _ = chat_client
    store = registry.store
    audit_id = 'a' * 32
    other_audit = 'b' * 32
    issue_id = 'c' * 32

    with sqlite3.connect(store.path) as db:
        db.execute('INSERT INTO logs(time,payload) VALUES(?,?)', (time.time() - 100, json.dumps({
            'event': 'human_review', 'audit_id': audit_id, 'issue_id': issue_id,
            'decision': 'confirmed', 'session': 'RAW_SESSION_SECRET',
        })))
    store.log(event='scan_completed', audit_id=audit_id, issue_id=issue_id,
              decision='confirmed')
    store.log(event='human_review', audit_id=other_audit, issue_id=issue_id,
              decision='confirmed')
    store.log(event='human_review', audit_id=audit_id, issue_id='f' * 32,
              decision='confirmed')
    store.log(event='human_review', audit_id=audit_id, issue_id=issue_id,
              decision='confirmed')
    store.log(event='human_review', audit_id=audit_id, issue_id=issue_id,
              decision='false_positive')

    traces = []
    real_connect = store.connect

    @contextmanager
    def traced_connect():
        with real_connect() as db:
            db.set_trace_callback(traces.append)
            yield db

    monkeypatch.setattr(store, 'connect', traced_connect)
    history = store.review_history(audit_id, issue_id, limit=2)
    sql = ' '.join(traces)

    assert [entry['decision'] for entry in history] == ['confirmed', 'confirmed']
    assert history[0]['reviewer'] is None
    assert 'time' in history[0]
    assert "json_extract(payload,'$.event')='human_review'" in sql
    assert "json_extract(payload,'$.audit_id')=" in sql
    assert "json_extract(payload,'$.issue_id')=" in sql
    assert 'ORDER BY id ASC, time ASC' in sql
    assert 'LIMIT ' in sql
    assert 'SELECT time,payload FROM logs WHERE ' in sql
    assert 'RAW_SESSION_SECRET' not in json.dumps(history)

    assert len(store.review_history(audit_id, issue_id, limit=1)) == 1
    all_issues = store.review_history(audit_id, limit=10)
    assert len(all_issues) == 4
    assert [entry['decision'] for entry in all_issues][-1] == 'false_positive'


def summary_issue(issue_id, rule_id, scanner='semgrep'):
    issue = batch_review_issue(issue_id)
    issue['evidence'][0]['rule_id'] = rule_id
    issue['evidence'][0]['tool'] = scanner
    issue['explanation'] = 'SUMMARY_SECRET_SOURCE'
    return issue


def test_review_summary_empty_and_all_unreviewed(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    empty = seed_audit(registry, sid, target, [])
    response = client.get(f'/api/audits/{empty}/review-summary')
    assert response.status_code == 200
    assert response.json() == {
        'overall': {'total': 0, 'reviewed': 0, 'unreviewed': 0,
                    'confirmed': 0, 'false_positive': 0},
        'by_rule': {}, 'by_scanner': {},
    }

    audit_id = seed_audit(registry, sid, target, [
        summary_issue('a' * 32, 'lg.rule.a', 'semgrep'),
        summary_issue('b' * 32, 'lg.rule.b', 'patterns'),
    ])
    response = client.get(f'/api/audits/{audit_id}/review-summary')
    summary = response.json()
    assert summary['overall'] == {'total': 2, 'reviewed': 0, 'unreviewed': 2,
                                  'confirmed': 0, 'false_positive': 0}
    assert summary['by_rule']['lg.rule.a']['total'] == 1
    assert summary['by_scanner']['semgrep']['unreviewed'] == 1
    assert 'SUMMARY_SECRET_SOURCE' not in response.text


def test_review_summary_partial_legacy_and_conflict(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [
        summary_issue('a' * 32, 'lg.rule.a'),
        summary_issue('b' * 32, 'lg.rule.a'),
        summary_issue('c' * 32, 'lg.rule.b'),
        summary_issue('d' * 32, 'lg.rule.b'),
    ])
    note_secret = 'SUMMARY_NOTE_SECRET'
    registry.store.review(audit_id, sid, 'a' * 32, 'confirmed', note_secret)
    with sqlite3.connect(registry.store.path) as db:
        # Legacy row: no rule_id/model_verdict metadata.
        db.execute("INSERT INTO reviews(audit_id,issue_id,decision) VALUES(?,?,?)",
                   (audit_id, 'b' * 32, 'false_positive'))
        # Conflicting/invalid state must not inflate reviewed counts.
        db.execute("INSERT INTO reviews(audit_id,issue_id,decision) VALUES(?,?,?)",
                   (audit_id, 'c' * 32, 'conflicting'))

    response = client.get(f'/api/audits/{audit_id}/review-summary')
    summary = response.json()
    assert summary['overall'] == {'total': 4, 'reviewed': 2, 'unreviewed': 2,
                                  'confirmed': 1, 'false_positive': 1}
    assert summary['by_rule']['lg.rule.a'] == {
        'total': 2, 'reviewed': 2, 'unreviewed': 0, 'confirmed': 1, 'false_positive': 1}
    assert summary['by_rule']['lg.rule.b'] == {
        'total': 2, 'reviewed': 0, 'unreviewed': 2, 'confirmed': 0, 'false_positive': 0}
    assert summary['by_scanner']['semgrep']['total'] == 4
    for forbidden in (note_secret, 'SUMMARY_SECRET_SOURCE', sid):
        assert forbidden not in response.text


def test_review_summary_requires_ownership(chat_client):
    client, registry, target, _ = chat_client
    foreign = seed_audit(registry, 'other-session', target, [summary_issue('a' * 32, 'lg.rule')])
    response = client.get(f'/api/audits/{foreign}/review-summary')
    assert response.status_code == 400
    assert 'Unknown audit_id for this session' in response.json()['error']


def test_ui_review_summary_helpers():
    result = run_ui('''
      const summary = {
        overall: {total: 4, reviewed: 1, unreviewed: 3, confirmed: 1, false_positive: 0},
        by_rule: {
          'lg.rule.b': {total: 1, reviewed: 0, unreviewed: 1, confirmed: 0, false_positive: 0},
          'lg.rule.a': {total: 3, reviewed: 1, unreviewed: 2, confirmed: 1, false_positive: 0}
        }
      };
      const rows = reviewSummaryRuleRows(summary);
      return {percent: reviewSummaryPercent(summary),
              empty: reviewSummaryPercent(null),
              rules: rows.map((row) => row.rule),
              text: reviewSummaryRowText(rows[0])};
    ''')
    assert result['percent'] == 25
    assert result['empty'] == 0
    assert result['rules'] == ['lg.rule.a', 'lg.rule.b']
    assert result['text'] == 'lg.rule.a · 1/3 · 确认 1 · 误报 0'


def test_ui_poll_audit_refreshes_summary_after_multipage_completion():
    result = run_ui('''
      return (async () => {
      state.ready = true;
      state.pollEpoch = 7;
      state.audit = {audit_id: 'a'.repeat(32), status: 'queued', issues: []};
      const refreshSnapshots = [];
      let stage = 0;
      tool = async (name, args) => {
        stage += 1;
        if (stage === 1) return {status: 'running', progress: 40, issues: []};
        if (args.offset === 1) return {
          status: 'completed', progress: 100, truncated: false,
          issues: [{id: 'b'.repeat(32)}, {id: 'c'.repeat(32)}], audit_id: 'a'.repeat(32)
        };
        return {
          status: 'completed', progress: 100, truncated: true, next_offset: 1,
          issues: [{id: 'd'.repeat(32)}], audit_id: 'a'.repeat(32)
        };
      };
      renderAudit = () => {};
      renderSeverityFilterCounts = () => {};
      updateIssueGroupBulkButtons = () => {};
      alertIn = () => {};
      announce = () => {};
      loadReviewSummary = () => {
        refreshSnapshots.push(state.audit.issues.map((issue) => issue.id));
      };
      const historyCalls = [];
      loadAuditReviewHistory = () => { historyCalls.push('history'); };
      await pollAudit(7);
      await pollAudit(7);
      return {status: state.audit.status, refreshSnapshots, historyCalls};
      })();
    ''')
    assert result['status'] == 'completed'
    assert result['refreshSnapshots'] == [
        ['d' * 32, 'b' * 32, 'c' * 32]]
    assert result['historyCalls'] == ['history']


def test_ui_review_summary_ignores_out_of_order_promises():
    result = run_ui('''
      return (async () => {
      state.ready = true;
      state.audit = {audit_id: 'current-audit'};
      state.reviewSummary = null;
      state.reviewSummarySeq = 0;
      const resolvers = [];
      request = async () => new Promise((resolve) => resolvers.push(resolve));
      renderReviewSummary = () => {};
      const first = loadReviewSummary();
      const second = loadReviewSummary();
      resolvers[1]({overall: {total: 2, reviewed: 2, unreviewed: 0,
                              confirmed: 2, false_positive: 0}, by_rule: {}});
      for (let index = 0; index < 5; index += 1) await Promise.resolve();
      const afterNew = state.reviewSummary.overall.total;
      resolvers[0]({overall: {total: 1, reviewed: 1, unreviewed: 0,
                              confirmed: 1, false_positive: 0}, by_rule: {}});
      await Promise.all([first, second]);
      return {afterNew, final: state.reviewSummary.overall.total,
              seq: state.reviewSummarySeq};
      })();
    ''')
    assert result == {'afterNew': 2, 'final': 2, 'seq': 2}


def test_review_history_export_empty(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    response = client.get(f'/api/audits/{audit_id}/review-history/export.csv')
    assert response.status_code == 200
    assert response.content.startswith(b'\xef\xbb\xbf')
    assert b'\r\n' in response.content
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    assert rows == [list(REVIEW_HISTORY_CSV_FIELDS)]


def test_review_history_export_fields_order_and_redaction(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    issue = summary_issue('a' * 32, '=cmd|rule')
    issue['locations'][0]['path'] = '+C:/src/中文,新/订单\n详情.py'
    issue['explanation'] = 'HISTORY_EXPORT_SECRET_SOURCE'
    audit_id = seed_audit(registry, sid, target, [issue])
    note_secret = 'HISTORY_EXPORT_SECRET_NOTE'
    legacy_time = time.time() - 100
    with sqlite3.connect(registry.store.path) as db:
        db.execute('INSERT INTO logs(time,payload) VALUES(?,?)', (legacy_time, json.dumps({
            'event': 'human_review', 'audit_id': audit_id, 'issue_id': 'a' * 32,
            'decision': 'confirmed', 'session': 'HISTORY_EXPORT_RAW_SESSION',
            'time': legacy_time,
        })))
    registry.store.review(audit_id, sid, 'a' * 32, 'false_positive', note_secret)

    response = client.get(f'/api/audits/{audit_id}/review-history/export.csv')
    assert response.status_code == 200
    raw = response.content
    assert raw.startswith(b'\xef\xbb\xbf')
    assert b'\r\n' in raw
    rows = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    assert rows[0] == list(REVIEW_HISTORY_CSV_FIELDS)
    assert len(rows) == 3
    assert [row[7] for row in rows[1:]] == ['confirmed', 'false_positive']
    assert all(len(row) == 9 for row in rows)
    assert all(row[0] == audit_id for row in rows[1:])
    assert rows[1][8] == ''
    assert rows[2][8].startswith('session-')
    assert rows[2][3] == "'=cmd|rule"
    assert rows[2][5] == "'+C:/src/中文,新/订单\n详情.py"
    for forbidden in (note_secret, 'HISTORY_EXPORT_SECRET_SOURCE',
                      'HISTORY_EXPORT_RAW_SESSION', sid):
        assert forbidden not in response.text


def test_review_history_export_requires_ownership(chat_client):
    client, registry, target, _ = chat_client
    foreign = seed_audit(registry, 'other-session', target,
                         [summary_issue('a' * 32, 'lg.rule')])
    response = client.get(f'/api/audits/{foreign}/review-history/export.csv')
    assert response.status_code == 400
    assert 'Unknown audit_id for this session' in response.json()['error']


def test_ui_review_history_export_filename():
    result = run_ui("return reviewHistoryExportFilename('abc-123/456');")
    assert result == 'localguard-review-history-abc-123_456.csv'


def test_review_history_export_is_unbounded_and_ordered(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    total = 1005
    records = []
    for index in range(total):
        latest = index == total - 1
        records.append((1000 + index, json.dumps({
            'event': 'human_review', 'audit_id': audit_id,
            'issue_id': 'z' * 32 if latest else 'a' * 32,
            'rule_id': 'lg.rule.latest' if latest else f'lg.rule.{index:04d}',
            'scanner': 'semgrep', 'path': 'C:/src/中文/latest.py' if latest else 'C:/src/a.py',
            'line': 1, 'decision': 'confirmed' if latest else 'false_positive',
            'reviewer': 'session-' + f'{index:012x}', 'time': 1000 + index,
        })))
    with sqlite3.connect(registry.store.path) as db:
        db.executemany('INSERT INTO logs(time,payload) VALUES(?,?)', records)

    response = client.get(f'/api/audits/{audit_id}/review-history/export.csv')
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    assert rows[0] == list(REVIEW_HISTORY_CSV_FIELDS)
    assert len(rows) == total + 1
    assert rows[1][3] == 'lg.rule.0000'
    assert rows[-1][3] == 'lg.rule.latest'
    assert rows[-1][2] == 'z' * 32
    assert rows[-1][7] == 'confirmed'
    assert [row[7] for row in rows[1:]] == ['false_positive'] * (total - 1) + ['confirmed']

    bounded = client.get(f'/api/audits/{audit_id}/review-history')
    assert bounded.status_code == 200
    assert len(bounded.json()['history']) == 200


def test_ui_review_summary_scanner_rows():
    result = run_ui('''
      const summary = {
        by_scanner: {
          'semgrep': {total: 3, reviewed: 2, unreviewed: 1, confirmed: 1, false_positive: 1},
          'patterns': {total: 2, reviewed: 0, unreviewed: 2, confirmed: 0, false_positive: 0}
        }
      };
      const rows = reviewSummaryScannerRows(summary);
      return {names: rows.map((row) => row.scanner),
              texts: rows.map((row) => reviewSummaryRowText(row))};
    ''')
    assert result['names'] == ['patterns', 'semgrep']
    assert result['texts'] == [
        'patterns · 0/2 · 确认 0 · 误报 0',
        'semgrep · 2/3 · 确认 1 · 误报 1',
    ]


def test_ui_review_summary_view_switch_and_refresh():
    result = run_ui('''
      const elements = {
        'review-summary': {hidden: false},
        'review-progress': {value: 0},
        'review-progress-label': {textContent: ''},
        'review-view-rule': {setAttribute(name, value) { this[name] = value; }},
        'review-view-scanner': {setAttribute(name, value) { this[name] = value; }},
        'review-summary-rules': {items: [], replaceChildren(...items) { this.items = items; }}
      };
      globalThis.document = {
        getElementById: (id) => elements[id],
        createElement: (tag) => ({tag, className: '', textContent: ''})
      };
      const summary = {
        overall: {total: 2, reviewed: 1, unreviewed: 1, confirmed: 1, false_positive: 0},
        by_rule: {'lg.rule': {total: 2, reviewed: 1, unreviewed: 1,
                              confirmed: 1, false_positive: 0}},
        by_scanner: {'semgrep': {total: 2, reviewed: 1, unreviewed: 1,
                                 confirmed: 1, false_positive: 0}}
      };
      state.reviewSummary = summary;
      state.reviewView = 'rule';
      renderReviewSummary();
      const initial = elements['review-summary-rules'].items.map((item) => item.textContent);
      setReviewView('scanner');
      const switched = elements['review-summary-rules'].items.map((item) => item.textContent);
      const aria = elements['review-view-scanner']['aria-pressed'];
      const ruleAria = elements['review-view-rule']['aria-pressed'];
      state.reviewSummary = {
        ...summary,
        by_scanner: {'semgrep': {total: 2, reviewed: 2, unreviewed: 0,
                                 confirmed: 1, false_positive: 1}}
      };
      renderReviewSummary();
      const refreshed = elements['review-summary-rules'].items.map((item) => item.textContent);
      return {initial, switched, aria, ruleAria, refreshed, view: state.reviewView};
    ''')
    assert result == {
        'initial': ['lg.rule · 1/2 · 确认 1 · 误报 0'],
        'switched': ['semgrep · 1/2 · 确认 1 · 误报 0'],
        'aria': 'true',
        'ruleAria': 'false',
        'refreshed': ['semgrep · 2/2 · 确认 1 · 误报 1'],
        'view': 'scanner',
    }


def test_filtered_csv_export_subset_order_and_redaction(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    first = summary_issue('a' * 32, '=cmd|rule')
    first['locations'][0]['path'] = '+C:/src/中文,新/订单\n详情.py'
    first['explanation'] = 'FILTERED_EXPORT_SECRET_SOURCE'
    audit_id = seed_audit(registry, sid, target, [
        first, summary_issue('b' * 32, 'lg.rule.b'), summary_issue('c' * 32, 'lg.rule.c')])

    response = client.post(f'/api/audits/{audit_id}/export.csv',
                           json={'issue_ids': ['c' * 32, 'a' * 32]})
    assert response.status_code == 200
    assert response.content.startswith(b'\xef\xbb\xbf')
    assert b'\r\n' in response.content
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    assert rows[0] == list(CSV_FIELDS)
    assert len(rows) == 3
    assert [row[0] for row in rows[1:]] == ['a' * 32, 'c' * 32]
    assert rows[1][1] == "'=cmd|rule"
    assert rows[1][4] == "'+C:/src/中文,新/订单\n详情.py"
    for forbidden in ('FILTERED_EXPORT_SECRET_SOURCE', sid, 'RAW_SESSION_SECRET'):
        assert forbidden not in response.text


def test_filtered_csv_export_validation_and_ownership(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    endpoint = f'/api/audits/{audit_id}/export.csv'

    assert client.post(endpoint, json={'issue_ids': []}).status_code == 400
    assert client.post(endpoint, json={'issue_ids': ['unknown']}).status_code == 400
    assert client.post(endpoint, headers={'x-csrf-token': 'bad'},
                       json={'issue_ids': ['a' * 32]}).status_code == 403

    foreign = seed_audit(registry, 'other-session', target,
                         [summary_issue('a' * 32, 'lg.rule')])
    assert client.post(f'/api/audits/{foreign}/export.csv',
                       json={'issue_ids': ['a' * 32]}).status_code == 400


def test_ui_filtered_csv_filename():
    result = run_ui("return filteredCsvFilename('abc-123/456');")
    assert result == 'localguard-abc-123_456-filtered.csv'


def test_review_history_api_six_field_contract(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    registry.store.review(audit_id, sid, 'a' * 32, 'confirmed', 'CONTRACT_SECRET_NOTE')
    response = client.get(f'/api/audits/{audit_id}/review-history')
    assert response.status_code == 200
    entries = response.json()['history']
    assert len(entries) == 1
    assert set(entries[0]) == {'time', 'reviewer', 'decision', 'rule_id', 'path', 'line'}
    assert 'CONTRACT_SECRET_NOTE' not in response.text


def test_ui_review_activity_rows_newest_first():
    result = run_ui('''
      const rows = reviewActivityRows([
        {time: '2026-11-30T01:00:00Z', decision: 'confirmed'},
        {time: '2026-11-30T03:00:00Z', decision: 'false_positive'},
        {time: '2026-11-30T02:00:00Z', decision: 'confirmed'}
      ]);
      return rows.map((row) => row.decision + ':' + row.time);
    ''')
    assert result == [
        'false_positive:2026-11-30T03:00:00Z',
        'confirmed:2026-11-30T02:00:00Z',
        'confirmed:2026-11-30T01:00:00Z',
    ]


def test_ui_review_activity_load_empty_and_error():
    result = run_ui('''
      return (async () => {
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {
            hidden: false, textContent: '', items: [],
            replaceChildren(...items) { this.items = items; }
          };
          return elements[id];
        },
        createElement: (tag) => ({tag, className: '', textContent: ''})
      };
      state.ready = true;
      state.audit = {audit_id: 'audit-a', status: 'completed'};
      state.auditReviewHistory = null;
      state.auditReviewHistorySeq = 0;
      state.auditReviewHistoryError = '';
      const paths = [];
      request = async (path) => {
        paths.push(path);
        return {history: [
          {time: '2026-11-30T01:00:00Z', reviewer: 'session-old', decision: 'confirmed',
           rule_id: 'lg.rule.a', path: 'C:/src/a.py', line: 1},
          {time: '2026-11-30T03:00:00Z', reviewer: 'session-new', decision: 'false_positive',
           rule_id: 'lg.rule.b', path: 'C:/src/b.py', line: 2}
        ]};
      };
      await loadAuditReviewHistory();
      const loaded = {
        path: paths[0],
        status: document.getElementById('review-activity-status').textContent,
        lines: document.getElementById('review-activity-list').items.map((item) => item.textContent)
      };
      request = async () => ({history: []});
      await loadAuditReviewHistory();
      const empty = document.getElementById('review-activity-status').textContent;
      request = async () => { throw new ApiError('无权访问该审计'); };
      await loadAuditReviewHistory();
      const failed = document.getElementById('review-activity-status').textContent;
      return {loaded, empty, failed};
      })();
    ''')
    assert result['loaded']['path'] == '/api/audits/audit-a/review-history?limit=200&latest=1'
    assert result['loaded']['status'] == '最近 2 条复核记录'
    assert result['loaded']['lines'][0].startswith('2026-11-30T03:00:00Z · session-new · false_positive')
    assert result['loaded']['lines'][1].startswith('2026-11-30T01:00:00Z · session-old · confirmed')
    assert result['empty'] == '暂无复核记录。'
    assert result['failed'] == '复核动态加载失败：无权访问该审计'


def test_review_history_latest_returns_newest_200(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    records = []
    for index in range(205):
        stamp = 1000 + index
        records.append((stamp, json.dumps({
            'event': 'human_review', 'audit_id': audit_id, 'issue_id': 'a' * 32,
            'decision': 'confirmed', 'rule_id': f'lg.rule.{index:03d}',
            'scanner': 'semgrep', 'path': 'C:/src/a.py', 'line': 1,
            'reviewer': f'session-{index:03d}', 'time': stamp,
        })))
    with sqlite3.connect(registry.store.path) as db:
        db.executemany('INSERT INTO logs(time,payload) VALUES(?,?)', records)

    default = client.get(f'/api/audits/{audit_id}/review-history')
    assert default.status_code == 200
    default_rules = [entry['rule_id'] for entry in default.json()['history']]
    assert len(default_rules) == 200
    assert default_rules[0] == 'lg.rule.000'
    assert default_rules[-1] == 'lg.rule.199'

    latest = client.get(f'/api/audits/{audit_id}/review-history?limit=200&latest=1')
    assert latest.status_code == 200
    latest_rules = [entry['rule_id'] for entry in latest.json()['history']]
    assert len(latest_rules) == 200
    assert latest_rules[0] == 'lg.rule.204'
    assert latest_rules[-1] == 'lg.rule.005'
    assert not any(rule in latest_rules for rule in
                   ('lg.rule.000', 'lg.rule.001', 'lg.rule.002', 'lg.rule.003', 'lg.rule.004'))
    assert set(latest.json()['history'][0]) == {
        'time', 'reviewer', 'decision', 'rule_id', 'path', 'line'}


def test_ui_review_activity_ignores_out_of_order_promises():
    result = run_ui('''
      return (async () => {
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {
            hidden: false, textContent: '', items: [],
            replaceChildren(...items) { this.items = items; }
          };
          return elements[id];
        },
        createElement: (tag) => ({tag, className: '', textContent: ''})
      };
      state.ready = true;
      state.audit = {audit_id: 'audit-a', status: 'completed'};
      state.auditReviewHistory = null;
      state.auditReviewHistorySeq = 0;
      state.auditReviewHistoryLoading = false;
      state.auditReviewHistoryError = '';
      const resolvers = [];
      request = async () => new Promise((resolve) => resolvers.push(resolve));
      const first = loadAuditReviewHistory();
      const second = loadAuditReviewHistory();
      resolvers[1]({history: [
        {time: '2026-11-30T03:00:00Z', reviewer: 'session-new', decision: 'confirmed',
         rule_id: 'lg.rule.new', path: 'C:/src/new.py', line: 2}
      ]});
      for (let index = 0; index < 5; index += 1) await Promise.resolve();
      const afterNew = state.auditReviewHistory.length;
      resolvers[0]({history: [
        {time: '2026-11-30T01:00:00Z', reviewer: 'session-old', decision: 'false_positive',
         rule_id: 'lg.rule.old', path: 'C:/src/old.py', line: 1}
      ]});
      await Promise.all([first, second]);
      return {
        afterNew,
        final: state.auditReviewHistory.length,
        firstLine: document.getElementById('review-activity-list').items[0].textContent,
        seq: state.auditReviewHistorySeq
      };
      })();
    ''')
    assert result['afterNew'] == 1
    assert result['final'] == 1
    assert result['firstLine'].startswith('2026-11-30T03:00:00Z · session-new · confirmed · lg.rule.new')
    assert result['seq'] == 2


def test_recent_review_progress_filters_invalid_and_deleted_issues(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    audit_id = seed_audit(registry, sid, target, [
        summary_issue('a' * 32, 'lg.rule.a'),
        summary_issue('b' * 32, 'lg.rule.b'),
        summary_issue('c' * 32, 'lg.rule.c'),
    ])
    registry.store.review(audit_id, sid, 'a' * 32, 'confirmed')
    with sqlite3.connect(registry.store.path) as db:
        # Legacy metadata-free decision still counts for a current issue.
        db.execute('INSERT INTO reviews(audit_id,issue_id,decision) VALUES(?,?,?)',
                   (audit_id, 'b' * 32, 'false_positive'))
        # Invalid status and deleted issue must not pollute counts.
        db.execute('INSERT INTO reviews(audit_id,issue_id,decision) VALUES(?,?,?)',
                   (audit_id, 'c' * 32, 'conflicting'))
        db.execute('INSERT INTO reviews(audit_id,issue_id,decision) VALUES(?,?,?)',
                   (audit_id, 'z' * 32, 'confirmed'))

    item = next(row for row in registry.store.recent(sid)
                if row['audit_id'] == audit_id)
    assert item['review_total'] == 3
    assert item['reviewed'] == 2
    assert item['confirmed'] == 1
    assert item['false_positive'] == 1
    assert all(row['audit_id'] != audit_id for row in registry.store.recent('other-session'))


def test_recent_review_progress_empty_and_running(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    empty_id = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    empty = next(row for row in registry.store.recent(sid)
                 if row['audit_id'] == empty_id)
    assert empty['review_total'] == 1
    assert empty['reviewed'] == 0
    assert empty['confirmed'] == 0
    assert empty['false_positive'] == 0

    running_id = seed_audit(registry, sid, target, [summary_issue('b' * 32, 'lg.rule')])
    registry.store.review(running_id, sid, 'b' * 32, 'confirmed')
    mark_audit_running(registry, running_id)
    running = next(row for row in registry.store.recent(sid)
                   if row['audit_id'] == running_id)
    assert running['status'] == 'running'
    assert not any(key in running for key in
                   ('review_total', 'reviewed', 'confirmed', 'false_positive'))


def test_ui_recent_audit_progress_label():
    result = run_ui('''
      return {
        partial: recentAuditProgress({review_total: 5, reviewed: 2}),
        full: recentAuditProgress({review_total: 3, reviewed: 3}),
        running: recentAuditProgress({status: 'running'}),
        label: recentAuditLabel({
          status: 'completed', target: 'C:/work/中文/repo', audit_id: 'abcdef1234567890',
          review_total: 5, reviewed: 2
        })
      };
    ''')
    assert result == {
        'partial': '已复核 2/5',
        'full': '已复核 3/3',
        'running': '',
        'label': 'completed · repo · abcdef12 · 已复核 2/5',
    }


def test_ui_render_recent_audits_preserves_selection():
    result = run_ui('''
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {
            value: '', hidden: false, items: [],
            replaceChildren(...items) { this.items = items; }
          };
          return elements[id];
        },
        createElement: () => ({
          value: '', textContent: '',
          cloneNode() { return {value: this.value, textContent: this.textContent}; }
        })
      };
      $('resume-select').value = 'bbbb';
      $('compare-base').value = 'aaaa';
      $('compare-current').value = 'bbbb';
      state.ready = true;
      renderRecentAudits([
        {audit_id: 'aaaa', status: 'completed', target: 'C:/repo', review_total: 3, reviewed: 0},
        {audit_id: 'bbbb', status: 'completed', target: 'C:/repo', review_total: 3, reviewed: 2}
      ]);
      return {
        resume: $('resume-select').value,
        resumeLabel: $('resume-select').items[1].textContent,
        base: $('compare-base').value,
        current: $('compare-current').value,
        baseLabel: $('compare-base').items[0].textContent
      };
    ''')
    assert result == {
        'resume': 'bbbb',
        'resumeLabel': 'completed · repo · bbbb · 已复核 2/3',
        'base': 'aaaa',
        'current': 'bbbb',
        'baseLabel': 'completed · repo · aaaa · 已复核 0/3',
    }


def test_registry_list_audits_schema_accepts_review_progress(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    completed = seed_audit(registry, sid, target, [
        summary_issue('a' * 32, 'lg.rule.a'), summary_issue('b' * 32, 'lg.rule.b')])
    registry.store.review(completed, sid, 'a' * 32, 'confirmed')
    running = seed_audit(registry, sid, target, [summary_issue('c' * 32, 'lg.rule.c')])
    mark_audit_running(registry, running)

    response = asyncio.run(registry.call('list_audits', {'limit': 10}, sid, 'test'))
    assert response['isError'] is False, response.get('error')
    audits = {item['audit_id']: item for item in response['data']['audits']}
    done = audits[completed]
    assert done['review_total'] == 2
    assert done['reviewed'] == 1
    assert done['confirmed'] == 1
    assert done['false_positive'] == 0
    assert not any(key in audits[running] for key in
                   ('review_total', 'reviewed', 'confirmed', 'false_positive'))


def test_web_list_audits_schema_accepts_review_progress(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    completed = seed_audit(registry, sid, target, [summary_issue('a' * 32, 'lg.rule')])
    registry.store.review(completed, sid, 'a' * 32, 'false_positive')
    running = seed_audit(registry, sid, target, [summary_issue('b' * 32, 'lg.rule')])
    mark_audit_running(registry, running)

    response = client.post('/api/tools/list_audits', json={'limit': 10})
    assert response.status_code == 200
    body = response.json()
    assert body['isError'] is False, body.get('error')
    audits = {item['audit_id']: item for item in body['data']['audits']}
    done = audits[completed]
    assert done['reviewed'] == 1
    assert done['false_positive'] == 1
    assert done['confirmed'] == 0
    assert not any(key in audits[running] for key in
                   ('review_total', 'reviewed', 'confirmed', 'false_positive'))


def test_ui_compare_filter_helpers():
    result = run_ui('''
      const data = {
        added: {count: 1, issues: [{
          issue_id: 'AAA111', rule_id: 'Lg.Rule', scanner: 'Semgrep', path: 'src/A.py'
        }]},
        removed: {count: 0, issues: []},
        unchanged: {count: 2, issues: [
          {issue_id: 'b', rule_id: 'lg.b', scanner: 'gitleaks', path: 'src/b.py',
           severity: 'high', review_status: 'unreviewed',
           base_review_status: 'unreviewed', current_review_status: 'confirmed'},
          {issue_id: 'c', rule_id: 'lg.c', scanner: 'semgrep', path: 'src/c.py',
           severity: 'low', review_status: 'confirmed',
           base_review_status: 'confirmed', current_review_status: 'confirmed'}
        ]}
      };
      return {
        byId: filteredCompareItems(data, 'added', 'aaa111', false).length,
        byRule: filteredCompareItems(data, 'added', 'rule', false).length,
        byScanner: filteredCompareItems(data, 'added', 'SEMGREP', false).length,
        byPath: filteredCompareItems(data, 'added', 'src/a', false).length,
        changed: filteredCompareItems(data, 'unchanged', '', true).map((item) => item.issue_id),
        all: filteredCompareItems(data, 'unchanged', '', false).map((item) => item.issue_id),
        bySeverity: filteredCompareItems(data, 'unchanged', '', false, 'high')
          .map((item) => item.issue_id),
        combined: filteredCompareItems(data, 'unchanged', 'src/b', true, 'high', 'unreviewed')
          .map((item) => item.issue_id),
        byReviewStatus: filteredCompareItems(data, 'unchanged', '', false, 'all', 'confirmed')
          .map((item) => item.issue_id),
        byScannerFilter: filteredCompareItems(data, 'unchanged', '', false, 'all', 'all', 'gitleaks')
          .map((item) => item.issue_id),
        byRuleFilter: filteredCompareItems(data, 'unchanged', '', false, 'all', 'all', 'all', 'lg.b')
          .map((item) => item.issue_id),
        ruleOptions: compareRuleOptions(data, 'unchanged'),
        count: compareFilterCount(3, 2, 1, 1, 1, 1)
      };
    ''')
    assert result == {
        'byId': 1, 'byRule': 1, 'byScanner': 1, 'byPath': 1,
        'changed': ['b'], 'all': ['b', 'c'], 'bySeverity': ['b'], 'combined': ['b'],
        'byReviewStatus': ['c'], 'byScannerFilter': ['b'], 'byRuleFilter': ['b'],
        'ruleOptions': ['lg.b', 'lg.c'],
        'count': '总数 3 / 严重度 2 / 复核状态 1 / 扫描器 1 / 规则 1 / 可见 1',
    }


def test_ui_compare_filter_render_and_reset():
    result = run_ui('''
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {
            hidden: false, textContent: '', items: [], value: '', checked: false,
            querySelectorAll: () => [],
            append(item) { this.items.push(item); },
            replaceChildren(...items) { this.items = items; }
          };
          return elements[id];
        },
        createElement: (tag) => ({
          tag, className: '', textContent: '', dataset: {}, children: [],
          append(...children) { this.children.push(...children); },
          setAttribute(name, value) { this.attrs = {...(this.attrs || {}), [name]: value}; },
          removeAttribute(name) { if (this.attrs) delete this.attrs[name]; },
          focus() {}
        })
      };
      state.comparison = {
        added: {count: 0, issues: []},
        removed: {count: 0, issues: []},
        unchanged: {count: 1, issues: [{
          issue_id: 'b', rule_id: 'lg.b', scanner: 'semgrep', path: 'src/b.py',
          severity: 'high', review_status: 'confirmed',
          base_review_status: 'confirmed', current_review_status: 'confirmed'
        }]}
      };
      state.compareGroup = 'unchanged';
      state.compareFilter = 'nomatch';
      state.compareSeverity = 'high';
      state.compareReviewStatus = 'confirmed';
      state.compareScanner = 'semgrep';
      state.compareRule = 'lg.b';
      state.compareStatusChangedOnly = true;
      renderComparison();
      const unchanged = {
        count: document.getElementById('compare-filter-count').textContent,
        lines: document.getElementById('compare-list').items.map((item) => item.textContent),
        statusLabelHidden: document.getElementById('compare-status-change-label').hidden
      };
      state.compareGroup = 'added';
      renderComparison();
      const addedStatusLabelHidden = document.getElementById('compare-status-change-label').hidden;
      state.compareFilter = 'src/b';
      state.compareSeverity = 'low';
      state.compareReviewStatus = 'false_positive';
      state.compareScanner = 'grype';
      state.compareRule = 'lg.z';
      state.compareStatusChangedOnly = true;
      resetCompareFilters(false);
      return {
        unchanged,
        addedStatusLabelHidden,
        reset: {
          filter: state.compareFilter,
          severity: state.compareSeverity,
          reviewStatus: state.compareReviewStatus,
          scanner: state.compareScanner,
          rule: state.compareRule,
          changedOnly: state.compareStatusChangedOnly,
          input: document.getElementById('compare-filter').value,
          severitySelect: document.getElementById('compare-severity-filter').value,
          reviewStatusSelect: document.getElementById('compare-review-status-filter').value,
          scannerSelect: document.getElementById('compare-scanner-filter').value,
          ruleSelect: document.getElementById('compare-rule-filter').value,
          checkbox: document.getElementById('compare-status-change').checked
        }
      };
    ''')
    assert result['unchanged'] == {
        'count': '总数 1 / 严重度 1 / 复核状态 1 / 扫描器 1 / 规则 1 / 可见 0',
        'lines': ['没有匹配的对比结果。'],
        'statusLabelHidden': False,
    }
    assert result['addedStatusLabelHidden'] is True
    assert result['reset'] == {
        'filter': '', 'severity': 'all', 'reviewStatus': 'all', 'scanner': 'all',
        'rule': 'all', 'changedOnly': False, 'input': '', 'severitySelect': 'all',
        'reviewStatusSelect': 'all', 'scannerSelect': 'all', 'ruleSelect': 'all',
        'checkbox': False,
    }


def test_alive_rejects_invalid_process_fields():
    now = time.time()
    assert alive(None, None) is False
    assert alive(True, now) is False
    assert alive(os.getpid(), True) is False
    assert alive(os.getpid(), float('inf')) is False
    assert alive('123', now) is False
    assert alive(0, now) is False
    assert alive(-1, now) is False
    assert alive(os.getpid(), 'not-a-time') is False
    assert alive(os.getpid(), 0) is False
    assert alive(os.getpid(), -1.5) is False
    assert alive(os.getpid(), float('nan')) is False
    assert alive(os.getpid(), now + 60) is False


def test_alive_keeps_live_and_dead_pid_behavior():
    process = psutil.Process()
    assert alive(os.getpid(), process.create_time()) is True
    assert alive(999_999_997, time.time()) is False


@pytest.mark.parametrize('bad_result', ['{not-json', '[]', 'null'])
def test_claim_skips_corrupt_running_and_claims_next_queued(tmp_path, bad_result):
    directory = tmp_path / 'claim-store'
    directory.mkdir()
    store = Store(directory)
    now = time.time()
    with sqlite3.connect(store.path) as db:
        db.execute(
            'INSERT INTO jobs(id,session,created,state,args,result,pid,started,configuration) '
            'VALUES(?,?,?,?,?,?,NULL,NULL,?)',
            ('bad-running', 'session', now, 'running', '{}',
             bad_result, store.configuration))
        db.execute(
            'INSERT INTO jobs(id,session,created,state,args,result,pid,started,configuration) '
            'VALUES(?,?,?,?,?,?,NULL,NULL,?)',
            ('next-queued', 'session', now + 1, 'queued', '{}',
             json.dumps({'audit_id': 'next-queued', 'status': 'queued'}), store.configuration))

    claimed = store.claim()
    assert claimed is not None
    assert claimed['id'] == 'next-queued'
    with sqlite3.connect(store.path) as db:
        bad = db.execute('SELECT state, result FROM jobs WHERE id=?',
                         ('bad-running',)).fetchone()
        queued = db.execute('SELECT state FROM jobs WHERE id=?',
                            ('next-queued',)).fetchone()
    assert bad[0] == 'failed'
    assert json.loads(bad[1])['error'] == 'Audit worker stopped. Submit a new audit.'
    assert queued[0] == 'running'


def post_compare_filtered_export(client, base, current, issue_ids, **kwargs):
    return client.post('/api/audits/compare/export', json={
        'base_audit_id': base, 'current_audit_id': current, 'issue_ids': issue_ids,
    }, **kwargs)


def test_compare_filtered_export_subset_keeps_group_order(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target,
                      [compare_export_issue('a' * 32), compare_export_issue('b' * 32)])
    current = seed_audit(registry, sid, target,
                         [compare_export_issue('b' * 32), compare_export_issue('c' * 32)])
    registry.store.review(current, sid, 'b' * 32, 'confirmed')

    response = post_compare_filtered_export(
        client, base, current, ['c' * 32, 'b' * 32, 'a' * 32])
    assert response.status_code == 200
    assert response.headers['X-Filtered-Count'] == '3'
    assert response.content.startswith(b'\xef\xbb\xbf')
    assert b'\r\n' in response.content
    rows = list(csv.reader(io.StringIO(response.content.decode('utf-8-sig'), newline='')))
    assert rows[0] == list(COMPARISON_CSV_FIELDS)
    assert [(row[0], row[1]) for row in rows[1:]] == [
        ('added', 'c' * 32), ('removed', 'a' * 32), ('unchanged', 'b' * 32)]
    assert rows[-1][-2:] == ['unreviewed', 'confirmed']


def test_compare_filtered_export_escapes_formulas_and_hides_source(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    tricky_path = '+C:/src/中文,新/订单\n详情.py'
    base = seed_audit(registry, sid, target, [compare_export_issue('a' * 32)])
    current = seed_audit(registry, sid, target, [compare_export_issue(
        'c' * 32, '=cmd|rule', tricky_path, '@sev')])

    response = post_compare_filtered_export(client, base, current, ['c' * 32])
    assert response.status_code == 200
    rows = list(csv.reader(io.StringIO(response.text, newline='')))
    added = rows[1]
    assert added[2] == "'=cmd|rule"
    assert added[4] == "'" + tricky_path
    assert added[6] == "'@sev"
    for forbidden in ('SECRET_SOURCE_SNIPPET_DO_NOT_EXPORT', 'SECRET_TOKEN_DO_NOT_EXPORT',
                      'RAW_SCANNER_PAYLOAD_SECRET'):
        assert forbidden not in response.text


def test_compare_filtered_export_rejects_bad_requests(chat_client):
    client, registry, target, _ = chat_client
    sid = client.cookies.get('localguard_session')
    base = seed_audit(registry, sid, target, [compare_issue('a' * 32)])
    current = seed_audit(registry, sid, target, [compare_issue('c' * 32)])
    foreign = seed_audit(registry, 'other-session', target, [compare_issue('a' * 32)])
    other_target = seed_audit(registry, sid, str(Path(target) / 'other'),
                              [compare_issue('a' * 32)])

    empty = post_compare_filtered_export(client, base, current, [])
    assert empty.status_code == 400
    assert 'non-empty list' in empty.json()['error']
    unknown = post_compare_filtered_export(client, base, current, ['unknown'])
    assert unknown.status_code == 400
    assert 'Unknown issue_id' in unknown.json()['error']
    foreign_response = post_compare_filtered_export(client, base, foreign, ['a' * 32])
    assert foreign_response.status_code == 400
    assert 'Unknown audit_id for this session' in foreign_response.json()['error']
    different_target = post_compare_filtered_export(client, base, other_target, ['a' * 32])
    assert different_target.status_code == 400
    assert 'different targets' in different_target.json()['error']
    bad_csrf = post_compare_filtered_export(
        client, base, current, ['a' * 32], headers={'x-csrf-token': ''})
    assert bad_csrf.status_code == 403
    assert 'CSRF' in bad_csrf.json()['error']


def test_ui_filtered_compare_export_controls():
    result = run_ui('''
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 1, issues: [{issue_id: 'a'}]},
        removed: {count: 0, issues: []},
        unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareStatusChangedOnly = false;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const button = {disabled: true};
      const base = {value: 'base-1'};
      const current = {value: 'current-1'};
      globalThis.document = {getElementById: (id) => (
        id === 'compare-base' ? base : id === 'compare-current' ? current : button)};
      updateCompareFilterExport();
      const shown = button.disabled;
      state.compareFilter = 'nomatch';
      updateCompareFilterExport();
      const filtered = button.disabled;
      state.compareFilter = '';
      state.exportingFilteredCompareCsv = true;
      updateCompareFilterExport();
      const exporting = button.disabled;
      return {
        shown, filtered, exporting,
        filename: compareFilteredExportFilename('abcdef123456', 'fedcba654321')
      };
    ''')
    assert result == {
        'shown': False,
        'filtered': True,
        'exporting': True,
        'filename': 'localguard-compare-abcdef12-fedcba65-filtered.csv',
    }


def test_ui_filtered_compare_export_requires_matching_audits():
    result = run_ui('''
      return (async () => {
        const elements = {};
        const makeElement = () => ({
          hidden: false, textContent: '', value: '', checked: false, items: [],
          replaceChildren() { this.items = []; },
          append(item) { this.items.push(item); },
          addEventListener() {}
        });
        globalThis.document = {
          getElementById: (id) => {
            if (!elements[id]) elements[id] = makeElement();
            return elements[id];
          },
          createElement: (tag) => ({tag, className: '', textContent: '', addEventListener() {}})
        };
        document.getElementById('compare-base').value = 'base-1';
        document.getElementById('compare-current').value = 'current-1';
        state.comparison = {
          base_audit_id: 'base-1', current_audit_id: 'current-1',
          added: {count: 1, issues: [{issue_id: 'a'}]},
          removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
        };
        state.compareGroup = 'added';
        state.compareFilter = '';
        state.compareStatusChangedOnly = false;
        state.ready = true;
        state.comparing = false;
        state.exportingCompareCsv = false;
        state.exportingFilteredCompareCsv = false;
        let requests = 0;
        request = async () => { requests += 1; return {blob: {}}; };

        updateCompareFilterExport();
        const matched = document.getElementById('compare-filter-export').disabled;
        document.getElementById('compare-base').value = 'other';
        updateCompareFilterExport();
        const switched = document.getElementById('compare-filter-export').disabled;
        await exportFilteredComparisonCsv();
        return {
          matched,
          switched,
          requests,
          alert: document.getElementById('compare-alert').items
            .map((item) => item.textContent).join(' ')
        };
      })();
    ''')
    assert result == {
        'matched': False,
        'switched': True,
        'requests': 0,
        'alert': '审计选择已变化，请重新对比',
    }


def test_ui_compare_focus_index_helper():
    result = run_ui('''
      return {
        down: compareFocusIndexFor('ArrowDown', 0, 3),
        up: compareFocusIndexFor('ArrowUp', 2, 3),
        home: compareFocusIndexFor('Home', 2, 3),
        end: compareFocusIndexFor('End', 0, 3),
        downAtEnd: compareFocusIndexFor('ArrowDown', 2, 3),
        upAtStart: compareFocusIndexFor('ArrowUp', 0, 3),
        empty: compareFocusIndexFor('ArrowDown', -1, 0)
      };
    ''')
    assert result == {
        'down': 1, 'up': 1, 'home': 0, 'end': 2,
        'downAtEnd': 2, 'upAtStart': 0, 'empty': -1,
    }


def test_ui_compare_list_keyboard_focus_and_filter_reset():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, className: '', textContent: '', value: '', checked: false,
        hidden: false, items: [], attrs: {}, dataset: {}, tabIndex: -1,
        querySelectorAll: () => [],
        contains(node) { return this.items.includes(node); },
        append(item) { this.items.push(item); },
        replaceChildren(...items) { this.items = items; },
        setAttribute(name, value) { this.attrs[name] = value; },
        removeAttribute(name) { delete this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener() {}
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = makeElement(id);
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          {issue_id: 'a', severity: 'high'},
          {issue_id: 'b', severity: 'low'},
          {issue_id: 'c', severity: 'medium'}
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareStatusChangedOnly = false;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      renderComparison();
      const list = document.getElementById('compare-list');
      list.querySelectorAll = (selector) => (
        selector === 'li[data-compare-index]' ? list.items : []
      );
      const snapshot = () => ({
        index: state.compareFocusIndex,
        active: list.items.indexOf(document.activeElement),
        current: list.items.map((item) => item.attrs['aria-current'] || null),
        tabIndexes: list.items.map((item) => item.tabIndex)
      });
      const initial = snapshot();
      let prevented = 0;
      const key = (name, target) => handleCompareListKeydown({
        key: name, target, preventDefault() { prevented += 1; }
      });
      key('ArrowDown', list.items[0]);
      const down = snapshot();
      key('End', list.items[1]);
      const end = snapshot();
      key('Home', list.items[2]);
      const home = snapshot();
      key('ArrowUp', list.items[0]);
      const up = snapshot();
      renderComparison({focusFirst: true});
      const reset = snapshot();
      return {initial, down, end, home, up, reset, prevented};
    ''')
    assert result['initial'] == {
        'index': 0, 'active': -1, 'current': ['true', None, None],
        'tabIndexes': [0, -1, -1],
    }
    assert result['down'] == {
        'index': 1, 'active': 1, 'current': [None, 'true', None],
        'tabIndexes': [-1, 0, -1],
    }
    assert result['end']['index'] == 2
    assert result['home']['index'] == 0
    assert result['up']['index'] == 0
    assert result['reset'] == {
        'index': 0, 'active': 0, 'current': ['true', None, None],
        'tabIndexes': [0, -1, -1],
    }
    assert result['prevented'] == 4


def test_ui_compare_location_text():
    result = run_ui('''
      return {
        full: compareLocationText({path: 'C:/src/a.py', line: 12}),
        pathOnly: compareLocationText({path: 'C:/src/a.py', line: ''}),
        missing: compareLocationText({path: '', line: 12})
      };
    ''')
    assert result == {
        'full': 'C:/src/a.py:12', 'pathOnly': 'C:/src/a.py', 'missing': '',
    }


def test_ui_compare_copy_button_focus_and_errors():
    result = run_ui('''
      return (async () => {
        const elements = {};
        const makeElement = (tag = '') => {
          const el = {
            tag, className: '', textContent: '', value: '', checked: false,
            hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
            listeners: {},
            querySelectorAll: () => [],
            contains(node) { return this.items.includes(node); },
            append(...children) { this.children.push(...children); },
            replaceChildren(...children) { this.items = children; },
            setAttribute(name, value) { this.attrs[name] = value; },
            removeAttribute(name) { delete this.attrs[name]; },
            focus() { globalThis.document.activeElement = this; },
            addEventListener(type, handler) { this.listeners[type] = handler; }
          };
          el.classList = {
            toggle(name, on) { if (on) el.attrs[name] = true; else delete el.attrs[name]; }
          };
          return el;
        };
        globalThis.document = {
          activeElement: null,
          getElementById: (id) => {
            if (!elements[id]) elements[id] = makeElement(id);
            return elements[id];
          },
          createElement: (tag) => makeElement(tag)
        };
        const copied = [];
        globalThis.navigator = {
          clipboard: {writeText: async (value) => { copied.push(value); }}
        };
        document.getElementById('compare-base').value = 'base-1';
        document.getElementById('compare-current').value = 'current-1';
        const issueAt = (id, line) => ({
          issue_id: id, path: `C:/src/${id}.py`, line, rule_id: 'lg.rule', scanner: 'semgrep'
        });
        state.comparison = {
          base_audit_id: 'base-1', current_audit_id: 'current-1',
          added: {count: 3, issues: [issueAt('a', 1), issueAt('b', 2), issueAt('c', 3)]},
          removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
        };
        state.compareGroup = 'added';
        state.compareFilter = '';
        state.compareSeverity = 'all';
        state.compareStatusChangedOnly = false;
        state.ready = true;
        state.comparing = false;
        state.exportingCompareCsv = false;
        state.exportingFilteredCompareCsv = false;
        renderComparison();
        const list = document.getElementById('compare-list');
        list.querySelectorAll = (selector) => (
          selector === 'li[data-compare-index]' ? list.items : []
        );
        const button = list.items[1].children[1];
        const buttonEnabled = button.disabled === false;
        document.activeElement = button;
        await button.listeners.click();
        const success = {
          copied: copied.slice(),
          status: document.getElementById('compare-copy-status').textContent,
          active: list.items.indexOf(document.activeElement),
          current: list.items.map((item) => item.attrs['aria-current'] || null)
        };
        navigator.clipboard.writeText = async () => { throw new Error('denied'); };
        const secondButton = list.items[2].children[1];
        document.activeElement = secondButton;
        await secondButton.listeners.click();
        const failure = {
          status: document.getElementById('compare-copy-status').textContent,
          failed: Boolean(document.getElementById('compare-copy-status').attrs.error),
          active: list.items.indexOf(document.activeElement)
        };
        handleCompareListKeydown({
          key: 'ArrowDown', target: button, preventDefault() {}
        });
        return {
          buttonEnabled, success, failure,
          keyboardFromButton: state.compareFocusIndex
        };
      })();
    ''')
    assert result['buttonEnabled'] is True
    assert result['success'] == {
        'copied': ['C:/src/b.py:2'],
        'status': '已复制 C:/src/b.py:2',
        'active': 1,
        'current': [None, 'true', None],
    }
    assert result['failure'] == {
        'status': '复制失败：denied',
        'failed': True,
        'active': 2,
    }
    assert result['keyboardFromButton'] == 2


def test_ui_compare_review_change_count_helper():
    result = run_ui('''
      const item = (id, base, current) => ({
        issue_id: id, base_review_status: base, current_review_status: current
      });
      const data = {
        unchanged: {count: 3, issues: [
          item('a', 'unreviewed', 'confirmed'),
          item('b', 'confirmed', 'confirmed'),
          item('c', 'false_positive', 'confirmed')
        ]}
      };
      return compareReviewChangedCount(data);
    ''')
    assert result == 2


def test_ui_compare_review_change_count_render_and_filters():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = makeElement(id);
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, base, current) => ({
        issue_id: id, path: `C:/src/${id}.py`, line: 1, severity: 'low',
        base_review_status: base, current_review_status: current
      });
      const comparison = (issues) => ({
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 0, issues: []}, removed: {count: 0, issues: []},
        unchanged: {count: issues.length, issues}
      });
      state.comparison = comparison([
        item('a', 'unreviewed', 'confirmed'),
        item('b', 'confirmed', 'confirmed'),
        item('c', 'false_positive', 'confirmed')
      ]);
      state.compareGroup = 'unchanged';
      state.compareFilter = 'no-such-path';
      state.compareSeverity = 'high';
      state.compareStatusChangedOnly = true;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      renderComparison();
      const filtered = document.getElementById('compare-review-changes').textContent;
      const visibleCount = document.getElementById('compare-filter-count').textContent;
      state.compareGroup = 'added';
      renderComparison();
      const switched = document.getElementById('compare-review-changes').textContent;
      state.comparison = comparison([item('d', 'confirmed', 'confirmed')]);
      renderComparison();
      const rerun = document.getElementById('compare-review-changes').textContent;
      return {filtered, visibleCount, switched, rerun};
    ''')
    assert result['filtered'] == '复核变化 2'
    assert result['visibleCount'] == '总数 3 / 严重度 0 / 复核状态 3 / 扫描器 3 / 规则 3 / 可见 0'
    assert result['switched'] == '复核变化 2'
    assert result['rerun'] == '复核变化 0'


def test_ui_compare_review_status_filter_and_empty_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, severity, reviewStatus) => ({
        issue_id: id, path: `C:/src/${id}.py`, line: 1,
        rule_id: 'lg.rule', scanner: 'semgrep', severity,
        review_status: reviewStatus
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          item('a', 'high', 'unreviewed'),
          item('b', 'high', 'confirmed'),
          item('c', 'low', 'false_positive')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareStatusChangedOnly = false;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const snapshot = () => ({
        count: document.getElementById('compare-filter-count').textContent,
        lines: document.getElementById('compare-list').items
          .map((item) => item.children[0]?.textContent || item.textContent),
        exportDisabled: document.getElementById('compare-filter-export').disabled
      });
      renderComparison();
      const all = snapshot();
      state.compareReviewStatus = 'false_positive';
      renderComparison();
      const falsePositive = snapshot();
      state.compareReviewStatus = 'confirmed';
      state.compareFilter = 'no-match';
      renderComparison();
      const empty = snapshot();
      const select = document.getElementById('compare-review-status-filter');
      resetCompareFilters(false);
      return {
        all, falsePositive, empty,
        reset: {state: state.compareReviewStatus, select: select.value}
      };
    ''')
    assert result['all'] == {
        'count': '总数 3 / 严重度 3 / 复核状态 3 / 扫描器 3 / 规则 3 / 可见 3',
        'lines': [
            'a · lg.rule · semgrep · C:/src/a.py:1 · high · 待复核',
            'b · lg.rule · semgrep · C:/src/b.py:1 · high · 已确认',
            'c · lg.rule · semgrep · C:/src/c.py:1 · low · 误报',
        ],
        'exportDisabled': False,
    }
    assert result['falsePositive'] == {
        'count': '总数 3 / 严重度 3 / 复核状态 1 / 扫描器 3 / 规则 3 / 可见 1',
        'lines': ['c · lg.rule · semgrep · C:/src/c.py:1 · low · 误报'],
        'exportDisabled': False,
    }
    assert result['empty']['count'] == '总数 3 / 严重度 3 / 复核状态 1 / 扫描器 3 / 规则 3 / 可见 0'
    assert result['empty']['lines'] == ['没有匹配的对比结果。']
    assert result['empty']['exportDisabled'] is True
    assert result['reset'] == {'state': 'all', 'select': 'all'}


def test_ui_compare_scanner_filter_and_empty_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, scanner, severity) => ({
        issue_id: id, path: `C:/src/${id}.py`, line: 1,
        rule_id: 'lg.rule', scanner, severity, review_status: 'confirmed'
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          item('a', 'semgrep', 'high'),
          item('b', 'gitleaks', 'high'),
          item('c', 'grype', 'low')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareStatusChangedOnly = false;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const snapshot = () => ({
        count: document.getElementById('compare-filter-count').textContent,
        lines: document.getElementById('compare-list').items
          .map((item) => item.children[0]?.textContent || item.textContent),
        exportDisabled: document.getElementById('compare-filter-export').disabled
      });
      state.compareScanner = 'gitleaks';
      renderComparison();
      const gitleaks = snapshot();
      state.compareSeverity = 'low';
      renderComparison();
      const empty = snapshot();
      const select = document.getElementById('compare-scanner-filter');
      resetCompareFilters(false);
      return {
        gitleaks, empty,
        reset: {state: state.compareScanner, select: select.value}
      };
    ''')
    assert result['gitleaks'] == {
        'count': '总数 3 / 严重度 3 / 复核状态 3 / 扫描器 1 / 规则 3 / 可见 1',
        'lines': ['b · lg.rule · gitleaks · C:/src/b.py:1 · high · 已确认'],
        'exportDisabled': False,
    }
    assert result['empty']['count'] == '总数 3 / 严重度 1 / 复核状态 3 / 扫描器 1 / 规则 3 / 可见 0'
    assert result['empty']['lines'] == ['没有匹配的对比结果。']
    assert result['empty']['exportDisabled'] is True
    assert result['reset'] == {'state': 'all', 'select': 'all'}


def test_ui_compare_rule_filter_options_and_empty_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, rule, scanner, severity) => ({
        issue_id: id, path: `C:/src/${id}.py`, line: 1,
        rule_id: rule, scanner, severity, review_status: 'confirmed'
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          item('a', 'lg.a', 'semgrep', 'high'),
          item('b', 'lg.b', 'gitleaks', 'high'),
          item('c', 'lg.b', 'semgrep', 'low')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const ruleSelect = document.getElementById('compare-rule-filter');
      const options = () => ruleSelect.items.map((option) => ({
        text: option.textContent, value: option.value
      }));
      const snapshot = () => ({
        count: document.getElementById('compare-filter-count').textContent,
        lines: document.getElementById('compare-list').items
          .map((item) => item.children[0]?.textContent || item.textContent)
      });
      renderComparison();
      const initialOptions = options();
      state.compareRule = 'lg.b';
      renderComparison();
      const ruleOnly = snapshot();
      state.compareScanner = 'semgrep';
      state.compareSeverity = 'high';
      renderComparison();
      const empty = snapshot();
      state.compareGroup = 'removed';
      resetCompareFilters(false);
      renderComparison();
      return {
        initialOptions, ruleOnly, empty,
        reset: {state: state.compareRule, select: ruleSelect.value, options: options()}
      };
    ''')
    assert result['initialOptions'] == [
        {'text': '全部规则', 'value': 'all'},
        {'text': 'lg.a', 'value': 'lg.a'},
        {'text': 'lg.b', 'value': 'lg.b'},
    ]
    assert result['ruleOnly'] == {
        'count': '总数 3 / 严重度 3 / 复核状态 3 / 扫描器 3 / 规则 2 / 可见 2',
        'lines': [
            'b · lg.b · gitleaks · C:/src/b.py:1 · high · 已确认',
            'c · lg.b · semgrep · C:/src/c.py:1 · low · 已确认',
        ],
    }
    assert result['empty'] == {
        'count': '总数 3 / 严重度 2 / 复核状态 3 / 扫描器 2 / 规则 2 / 可见 0',
        'lines': ['没有匹配的对比结果。'],
    }
    assert result['reset'] == {
        'state': 'all', 'select': 'all',
        'options': [{'text': '全部规则', 'value': 'all'}],
    }


def test_ui_compare_path_group_helpers():
    result = run_ui('''
      const items = [
        {issue_id: 'z', path: 'src/z.py', severity: 'high'},
        {issue_id: 'a', path: 'src/a.py', severity: 'low'},
        {issue_id: 'b', path: 'src/a.py', severity: 'high'}
      ];
      state.comparison = {
        added: {count: items.length, issues: items},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'flat';
      const flat = displayCompareItems().map((item) => item.issue_id);
      state.compareGroupMode = 'path';
      return {
        groups: groupCompareItemsByPath(items).map((group) => ({
          path: group.name, ids: group.items.map((item) => item.issue_id)
        })),
        label: compareGroupLabel('src/a.py', 2),
        flat,
        grouped: displayCompareItems().map((item) => item.issue_id)
      };
    ''')
    assert result == {
        'groups': [
            {'path': 'src/a.py', 'ids': ['a', 'b']},
            {'path': 'src/z.py', 'ids': ['z']},
        ],
        'label': 'src/a.py · 2 条',
        'flat': ['z', 'a', 'b'],
        'grouped': ['a', 'b', 'z'],
    }


def test_ui_compare_path_group_render_focus_and_filters():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, path, severity) => ({
        issue_id: id, path, line: 1, severity, rule_id: 'lg.rule',
        scanner: 'semgrep', review_status: 'confirmed'
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          item('z', 'src/z.py', 'high'),
          item('a', 'src/a.py', 'low'),
          item('b', 'src/a.py', 'high')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'path';
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      renderComparison();
      const list = document.getElementById('compare-list');
      list.querySelectorAll = (selector) => (
        selector === 'li[data-compare-index]'
          ? list.items.filter((item) => item.dataset.compareIndex !== undefined)
          : []
      );
      const snapshot = () => ({
        nodes: list.items.map((item) => ({
          text: item.children[0]?.textContent || item.textContent,
          index: item.dataset.compareIndex || null,
          tabIndex: item.tabIndex,
          current: item.attrs['aria-current'] || null
        })),
        count: document.getElementById('compare-filter-count').textContent
      });
      const initial = snapshot();
      handleCompareListKeydown({key: 'ArrowDown', target: list.querySelectorAll()[0],
        preventDefault() {}});
      const down = state.compareFocusIndex;
      handleCompareListKeydown({key: 'End', target: list.querySelectorAll()[1],
        preventDefault() {}});
      const end = state.compareFocusIndex;
      state.compareSeverity = 'high';
      renderComparison();
      const filtered = snapshot();
      return {
        initial, down, end, filtered,
        exportOrder: displayCompareItems().map((item) => item.issue_id)
      };
    ''')
    assert result['initial']['count'] == '总数 3 / 严重度 3 / 复核状态 3 / 扫描器 3 / 规则 3 / 可见 3'
    assert result['initial']['nodes'] == [
        {'text': 'src/a.py · 2 条', 'index': None, 'tabIndex': -1, 'current': None},
        {'text': 'a · lg.rule · semgrep · src/a.py:1 · low · 已确认',
         'index': '0', 'tabIndex': 0, 'current': 'true'},
        {'text': 'b · lg.rule · semgrep · src/a.py:1 · high · 已确认',
         'index': '1', 'tabIndex': -1, 'current': None},
        {'text': 'src/z.py · 1 条', 'index': None, 'tabIndex': -1, 'current': None},
        {'text': 'z · lg.rule · semgrep · src/z.py:1 · high · 已确认',
         'index': '2', 'tabIndex': -1, 'current': None},
    ]
    assert result['down'] == 1
    assert result['end'] == 2
    assert result['filtered']['count'] == '总数 3 / 严重度 2 / 复核状态 3 / 扫描器 3 / 规则 3 / 可见 2'
    assert [node['text'] for node in result['filtered']['nodes']] == [
        'src/a.py · 1 条',
        'b · lg.rule · semgrep · src/a.py:1 · high · 已确认',
        'src/z.py · 1 条',
        'z · lg.rule · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['exportOrder'] == ['b', 'z']


def test_ui_compare_path_collapse_helper():
    result = run_ui('''
      const items = [
        {issue_id: 'z', path: 'src/z.py', severity: 'high'},
        {issue_id: 'a', path: 'src/a.py', severity: 'low'},
        {issue_id: 'b', path: 'src/a.py', severity: 'high'}
      ];
      state.comparison = {
        added: {count: items.length, issues: items},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'path';
      state.compareCollapsedGroups.clear();
      const before = displayCompareItems().map((item) => item.issue_id);
      const key = compareGroupKey('path', 'src/a.py');
      toggleCompareGroupCollapsed(key);
      const collapsed = {
        flag: isCompareGroupCollapsed(key),
        ids: displayCompareItems().map((item) => item.issue_id)
      };
      toggleCompareGroupCollapsed(key);
      return {
        before, collapsed,
        restored: displayCompareItems().map((item) => item.issue_id)
      };
    ''')
    assert result == {
        'before': ['a', 'b', 'z'],
        'collapsed': {'flag': True, 'ids': ['z']},
        'restored': ['a', 'b', 'z'],
    }


def test_ui_compare_path_collapse_render_focus_and_filters():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, path, severity) => ({
        issue_id: id, path, line: 1, severity, rule_id: 'lg.rule',
        scanner: 'semgrep', review_status: 'confirmed'
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 3, issues: [
          item('a', 'src/a.py', 'low'),
          item('b', 'src/a.py', 'high'),
          item('z', 'src/z.py', 'high')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'path';
      state.compareCollapsedGroups.clear();
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const list = document.getElementById('compare-list');
      renderComparison();
      list.querySelectorAll = (selector) => (
        selector === 'li[data-compare-index]'
          ? list.items.filter((item) => item.dataset.compareIndex !== undefined)
          : []
      );
      const snapshot = () => ({
        nodes: list.items.map((item) => item.children[0]?.textContent || item.textContent),
        toggles: list.items
          .filter((item) => item.children[0]?.dataset.compareGroupKey)
          .map((item) => ({
            key: item.children[0].dataset.compareGroupKey,
            expanded: item.children[0].attrs['aria-expanded']
          })),
        focus: (() => {
          const item = list.querySelectorAll('li[data-compare-index]')[state.compareFocusIndex];
          return item ? (item.children[0]?.textContent || item.textContent) : null;
        })(),
      });
      setCompareFocus(0);
      const before = snapshot();
      const toggleA = list.items
        .find((item) => item.children[0]?.dataset.compareGroupKey === 'path:src/a.py').children[0];
      toggleA.listeners.click();
      const collapsed = snapshot();
      state.compareSeverity = 'high';
      renderComparison();
      list.querySelectorAll = (selector) => (
        selector === 'li[data-compare-index]'
          ? list.items.filter((item) => item.dataset.compareIndex !== undefined)
          : []
      );
      const filtered = snapshot();
      const toggleFilteredA = list.items
        .find((item) => item.children[0]?.dataset.compareGroupKey === 'path:src/a.py').children[0];
      toggleFilteredA.listeners.click();
      const expanded = snapshot();
      return {
        before, collapsed, filtered, expanded,
        collapsedFlag: isCompareGroupCollapsed(compareGroupKey('path', 'src/a.py')),
        exportOrder: displayCompareItems().map((item) => item.issue_id)
      };
    ''')
    assert result['before']['toggles'] == [
        {'key': 'path:src/a.py', 'expanded': 'true'},
        {'key': 'path:src/z.py', 'expanded': 'true'},
    ]
    assert result['collapsed']['nodes'] == [
        'src/a.py · 2 条', 'src/z.py · 1 条',
        'z · lg.rule · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['collapsed']['toggles'][0] == {'key': 'path:src/a.py', 'expanded': 'false'}
    assert result['collapsed']['focus'] == 'z · lg.rule · semgrep · src/z.py:1 · high · 已确认'
    assert result['filtered']['nodes'] == [
        'src/a.py · 1 条', 'src/z.py · 1 条',
        'z · lg.rule · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['filtered']['toggles'][0] == {'key': 'path:src/a.py', 'expanded': 'false'}
    assert result['expanded']['nodes'] == [
        'src/a.py · 1 条',
        'b · lg.rule · semgrep · src/a.py:1 · high · 已确认',
        'src/z.py · 1 条',
        'z · lg.rule · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['expanded']['toggles'][0] == {'key': 'path:src/a.py', 'expanded': 'true'}
    assert result['collapsedFlag'] is False
    assert result['exportOrder'] == ['b', 'z']


def test_ui_compare_rule_group_and_collapsed_key_separation():
    result = run_ui('''
      const items = [
        {issue_id: 'z', path: 'src/z.py', rule_id: 'lg.rule.z', severity: 'high'},
        {issue_id: 'a', path: 'src/a.py', rule_id: 'lg.rule.a', severity: 'low'},
        {issue_id: 'b', path: 'src/a.py', rule_id: 'lg.rule.a', severity: 'high'}
      ];
      state.comparison = {
        added: {count: items.length, issues: items},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'rule';
      state.compareCollapsedGroups.clear();
      const groups = groupCompareItemsByRule(items).map((group) => ({
        name: group.name, ids: group.items.map((item) => item.issue_id)
      }));
      const initial = displayCompareItems().map((item) => item.issue_id);
      toggleCompareGroupCollapsed(compareGroupKey('path', 'src/a.py'));
      const pathKeyOnly = displayCompareItems().map((item) => item.issue_id);
      toggleCompareGroupCollapsed(compareGroupKey('rule', 'lg.rule.a'));
      const ruleCollapsed = displayCompareItems().map((item) => item.issue_id);
      state.compareGroupMode = 'path';
      const pathCollapsed = displayCompareItems().map((item) => item.issue_id);
      return {groups, initial, pathKeyOnly, ruleCollapsed, pathCollapsed};
    ''')
    assert result == {
        'groups': [
            {'name': 'lg.rule.a', 'ids': ['a', 'b']},
            {'name': 'lg.rule.z', 'ids': ['z']},
        ],
        'initial': ['a', 'b', 'z'],
        'pathKeyOnly': ['a', 'b', 'z'],
        'ruleCollapsed': ['z'],
        'pathCollapsed': ['z'],
    }


def test_ui_compare_rule_group_render_focus_and_filters():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: '', checked: false,
          hidden: false, items: [], children: [], attrs: {}, dataset: {}, tabIndex: -1,
          listeners: {},
          querySelectorAll: () => [],
          contains(node) { return this.items.includes(node); },
          append(...children) {
            this.children.push(...children);
            if (this.id === 'compare-list') this.items.push(...children);
          },
          replaceChildren(...children) { this.items = children; },
          setAttribute(name, value) { this.attrs[name] = value; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        el.classList = {toggle() {}};
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      document.getElementById('compare-base').value = 'base-1';
      document.getElementById('compare-current').value = 'current-1';
      const item = (id, rule, path, severity) => ({
        issue_id: id, path, rule_id: rule, line: 1, severity,
        scanner: 'semgrep', review_status: 'confirmed'
      });
      state.comparison = {
        base_audit_id: 'base-1', current_audit_id: 'current-1',
        added: {count: 4, issues: [
          item('z', 'lg.rule.z', 'src/z.py', 'high'),
          item('a', 'lg.rule.a', 'src/a.py', 'low'),
          item('b', 'lg.rule.a', 'src/a.py', 'high'),
          item('m', 'lg.rule.m', 'src/m.py', 'medium')
        ]},
        removed: {count: 0, issues: []}, unchanged: {count: 0, issues: []}
      };
      state.compareGroup = 'added';
      state.compareFilter = '';
      state.compareSeverity = 'all';
      state.compareReviewStatus = 'all';
      state.compareScanner = 'all';
      state.compareRule = 'all';
      state.compareStatusChangedOnly = false;
      state.compareGroupMode = 'rule';
      state.compareCollapsedGroups.clear();
      state.ready = true;
      state.comparing = false;
      state.exportingCompareCsv = false;
      state.exportingFilteredCompareCsv = false;
      const list = document.getElementById('compare-list');
      const setQuery = () => {
        list.querySelectorAll = (selector) => (
          selector === 'li[data-compare-index]'
            ? list.items.filter((item) => item.dataset.compareIndex !== undefined)
            : []
        );
      };
      const snapshot = () => ({
        nodes: list.items.map((item) => item.children[0]?.textContent || item.textContent),
        toggles: list.items
          .filter((item) => item.children[0]?.dataset.compareGroupKey)
          .map((item) => ({
            key: item.children[0].dataset.compareGroupKey,
            expanded: item.children[0].attrs['aria-expanded']
          })),
        focus: (() => {
          const item = list.querySelectorAll('li[data-compare-index]')[state.compareFocusIndex];
          return item ? (item.children[0]?.textContent || item.textContent) : null;
        })()
      });
      renderComparison();
      setQuery();
      const initial = snapshot();
      const toggleA = list.items
        .find((item) => item.children[0]?.dataset.compareGroupKey === 'rule:lg.rule.a')
        .children[0];
      toggleA.listeners.click();
      const collapsed = snapshot();
      state.compareSeverity = 'high';
      renderComparison();
      setQuery();
      const filtered = snapshot();
      const toggleFilteredA = list.items
        .find((item) => item.children[0]?.dataset.compareGroupKey === 'rule:lg.rule.a')
        .children[0];
      toggleFilteredA.listeners.click();
      const expanded = snapshot();
      return {initial, collapsed, filtered, expanded,
              exportOrder: displayCompareItems().map((item) => item.issue_id)};
    ''')
    assert result['initial']['toggles'] == [
        {'key': 'rule:lg.rule.a', 'expanded': 'true'},
        {'key': 'rule:lg.rule.m', 'expanded': 'true'},
        {'key': 'rule:lg.rule.z', 'expanded': 'true'},
    ]
    assert result['collapsed']['nodes'] == [
        'lg.rule.a · 2 条',
        'lg.rule.m · 1 条',
        'm · lg.rule.m · semgrep · src/m.py:1 · medium · 已确认',
        'lg.rule.z · 1 条',
        'z · lg.rule.z · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['collapsed']['focus'] == 'm · lg.rule.m · semgrep · src/m.py:1 · medium · 已确认'
    assert result['filtered']['nodes'] == [
        'lg.rule.a · 1 条', 'lg.rule.z · 1 条',
        'z · lg.rule.z · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['expanded']['nodes'] == [
        'lg.rule.a · 1 条',
        'b · lg.rule.a · semgrep · src/a.py:1 · high · 已确认',
        'lg.rule.z · 1 条',
        'z · lg.rule.z · semgrep · src/z.py:1 · high · 已确认',
    ]
    assert result['exportOrder'] == ['b', 'z']


def test_ui_issue_copy_location_helper():
    result = run_ui('''
      const issue = {
        locations: [
          {path: '', line: '1'},
          {path: 'C:/src/zero.py', line: '0'},
          {path: 'C:/src/first.py', line: '7'},
          {path: 'C:/src/second.py', line: '8'}
        ]
      };
      return {
        valid: issueCopyLocationText(issue),
        noLocation: issueCopyLocationText({locations: []}),
        noLine: issueCopyLocationText({locations: [{path: 'C:/src/no-line.py', line: ''}]}),
        stringLine: issueCopyLocationText({locations: [{path: 'C:/src/string.py', line: '12'}]})
      };
    ''')
    assert result == {
        'valid': 'C:/src/first.py:7',
        'noLocation': '',
        'noLine': '',
        'stringLine': 'C:/src/string.py:12',
    }


def test_ui_issue_copy_location_button_and_status():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, className: '', textContent: '', value: '', checked: false, disabled: false,
          hidden: false, children: [], attrs: {}, dataset: {}, listeners: {},
          classList: {
            toggle(name, on) { if (on) el.attrs[name] = true; else delete el.attrs[name]; },
            remove(name) { delete el.attrs[name]; },
            add(name) { el.attrs[name] = true; }
          },
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children; },
          querySelectorAll() { return []; },
          contains(node) { return this.children.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = makeElement(id);
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const copied = [];
      globalThis.navigator = {
        clipboard: {writeText: async (value) => { copied.push(value); }}
      };
      state.audit = {audit_id: 'audit-1', root: 'C:/src', status: 'completed'};
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.ready = true;
      state.batchReviewing = false;
      const issue = {
        id: 'issue-1', title: 'Finding 1', severity: 'high', category: 'other',
        locations: [
          {path: 'C:/src/zero.py', line: '0'},
          {path: 'C:/src/first.py', line: '7'},
          {path: 'C:/src/second.py', line: '8'}
        ]
      };
      const findButton = (root) => {
        for (const child of root.children || []) {
          if (String(child.className || '').includes('issue-copy-location')) return child;
          const found = findButton(child);
          if (found) return found;
        }
        return null;
      };
      const card = issueCard(issue);
      const button = findButton(card);
      const enabled = button && button.disabled === false;
      document.activeElement = button;
      await button.listeners.click();
      const success = {
        copied: copied.slice(),
        status: document.getElementById('issue-copy-status').textContent,
        focused: document.activeElement === button
      };
      navigator.clipboard.writeText = async () => { throw new Error('secret snippet'); };
      await button.listeners.click();
      const status = document.getElementById('issue-copy-status');
      const failure = {
        status: status.textContent,
        failed: Boolean(status.attrs.error),
        focused: document.activeElement === button
      };
      const noLocation = {
        id: 'issue-2', title: 'Finding 2', severity: 'low', category: 'other',
        locations: [{path: 'C:/src/no-line.py', line: ''}]
      };
      const disabledButton = findButton(issueCard(noLocation));
      return {enabled, success, failure, disabled: disabledButton.disabled};
    })();
    ''')
    assert result == {
        'enabled': True,
        'success': {
            'copied': ['C:/src/first.py:7'],
            'status': '已复制 C:/src/first.py:7',
            'focused': True,
        },
        'failure': {
            'status': '复制失败，请检查浏览器剪贴板权限。',
            'failed': True,
            'focused': True,
        },
        'disabled': True,
    }


def test_ui_issue_bulk_copy_helpers():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({
        value: 'all', textContent: '', disabled: true, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}},
        focus() { globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, severity, locations) => ({
        id, title: `Finding ${id}`, severity, category: 'other', locations
      });
      state.audit = {
        issues: [
          issue('a', 'high', [{path: 'src/a.py', line: '11'}]),
          issue('b', 'high', [{path: 'src/b.py', line: ''}]),
          issue('c', 'low', [{path: 'src/c.py', line: '33'}])
        ]
      };
      state.severity = 'high';
      const high = visibleIssueLocations();
      updateIssueBulkCopyButton();
      const highDisabled = document.getElementById('issue-bulk-copy').disabled;
      state.severity = 'low';
      const low = visibleIssueLocations();
      updateIssueBulkCopyButton();
      const lowDisabled = document.getElementById('issue-bulk-copy').disabled;
      state.severity = 'info';
      const info = visibleIssueLocations();
      updateIssueBulkCopyButton();
      const infoDisabled = document.getElementById('issue-bulk-copy').disabled;
      return {high, highDisabled, low, lowDisabled, info, infoDisabled};
    ''')
    assert result == {
        'high': ['src/a.py:11'], 'highDisabled': False,
        'low': ['src/c.py:33'], 'lowDisabled': False,
        'info': [], 'infoDisabled': True,
    }


def test_ui_issue_bulk_copy_status_and_focus():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = () => {
        const el = {
          value: 'all', textContent: '', disabled: false, dataset: {}, attrs: {},
          focus() { globalThis.document.activeElement = this; }
        };
        el.classList = {
          toggle(name, on) { if (on) el.attrs[name] = true; else delete el.attrs[name]; },
          remove(name) { delete el.attrs[name]; },
          add(name) { el.attrs[name] = true; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      const copied = [];
      globalThis.navigator = {
        clipboard: {writeText: async (value) => { copied.push(value); }}
      };
      const issue = (id, severity, locations) => ({
        id, title: `Finding ${id}`, severity, category: 'other', locations
      });
      state.audit = {
        issues: [
          issue('a', 'high', [{path: 'src/a.py', line: '11'}]),
          issue('b', 'high', [{path: 'src/b.py', line: ''}]),
          issue('c', 'high', [{path: 'src/c.py', line: '33'}])
        ]
      };
      state.severity = 'high';
      document.getElementById('issue-search').value = '';
      const button = document.getElementById('issue-bulk-copy');
      await copyVisibleIssueLocations(button);
      const success = {
        copied: copied.slice(),
        status: document.getElementById('issue-copy-status').textContent,
        focused: document.activeElement === button
      };
      navigator.clipboard.writeText = async () => { throw new Error('secret snippet'); };
      await copyVisibleIssueLocations(button);
      const status = document.getElementById('issue-copy-status');
      const failure = {
        status: status.textContent,
        failed: Boolean(status.attrs.error),
        focused: document.activeElement === button
      };
      document.getElementById('issue-search').value = 'not-found';
      await copyVisibleIssueLocations(button);
      const empty = {
        status: document.getElementById('issue-copy-status').textContent,
        focused: document.activeElement === button
      };
      return {success, failure, empty};
    })();
    ''')
    assert result == {
        'success': {
            'copied': ['src/a.py:11\nsrc/c.py:33'],
            'status': '已复制 2 条定位',
            'focused': True,
        },
        'failure': {
            'status': '复制失败，请检查浏览器剪贴板权限。',
            'failed': True,
            'focused': True,
        },
        'empty': {
            'status': '当前没有可复制的有效定位。',
            'focused': True,
        },
    }


def test_ui_issue_group_helpers_and_key_separation():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', children: [], dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path, rule, severity) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: rule, locations: path ? [{path, line: '7'}] : []
      });
      state.audit = {issues: [
        issue('z', 'src/z.py', 'lg.rule.z', 'high'),
        issue('a', 'src/a.py', 'lg.rule.a', 'low'),
        issue('b', 'src/a.py', 'lg.rule.b', 'high')
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      const fileGroups = groupIssuesBy(visibleIssues(), 'file').map((group) => ({
        name: group.name, ids: group.items.map((item) => item.id)
      }));
      const fileItems = issueDisplayItems().map((item) => item.id);
      toggleIssueGroupCollapsed(issueGroupKey('file', 'src/a.py'));
      const fileCollapsed = issueDisplayItems().map((item) => item.id);
      state.visibleIssueIds = fileCollapsed;
      state.selectedIssues = new Set(['issue-a', 'issue-z']);
      const selectedVisible = selectedVisibleIssueIds();
      state.issueGroupMode = 'rule';
      const ruleItems = issueDisplayItems().map((item) => item.id);
      toggleIssueGroupCollapsed(issueGroupKey('rule', 'lg.rule.a'));
      const ruleCollapsed = issueDisplayItems().map((item) => item.id);
      return {fileGroups, fileItems, fileCollapsed, selectedVisible, ruleItems, ruleCollapsed};
    ''')
    assert result == {
        'fileGroups': [
            {'name': 'src/a.py', 'ids': ['issue-a', 'issue-b']},
            {'name': 'src/z.py', 'ids': ['issue-z']},
        ],
        'fileItems': ['issue-a', 'issue-b', 'issue-z'],
        'fileCollapsed': ['issue-z'],
        'selectedVisible': ['issue-z'],
        'ruleItems': ['issue-a', 'issue-b', 'issue-z'],
        'ruleCollapsed': ['issue-b', 'issue-z'],
    }


def test_ui_issue_group_render_collapse_and_filter():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path, rule, severity) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: rule, locations: [{path, line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [
          issue('z', 'src/z.py', 'lg.rule.z', 'high'),
          issue('a', 'src/a.py', 'lg.rule.a', 'low'),
          issue('b', 'src/a.py', 'lg.rule.b', 'high')
        ]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      const snapshot = () => {
        const list = document.getElementById('issues-list');
        return {
          count: document.getElementById('filtered-count').textContent,
          groups: list.items.map((section) => ({
            text: section.children[0]?.textContent,
            key: section.children[0]?.dataset.issueGroupKey,
            expanded: section.children[0]?.attrs['aria-expanded'],
            cards: section.children.slice(1).filter((child) => String(child.className || '').includes('issue-card')).length
          }))
        };
      };
      renderIssues();
      const initial = snapshot();
      const list = document.getElementById('issues-list');
      list.items[0].children[0].listeners.click();
      const collapsed = snapshot();
      state.severity = 'high';
      renderIssues();
      const filtered = snapshot();
      state.issueGroupMode = 'rule';
      renderIssues();
      const ruleMode = snapshot();
      return {initial, collapsed, filtered, ruleMode};
    ''')
    assert result['initial'] == {
        'count': '3',
        'groups': [
            {'text': 'src/a.py · 2 条 · 高危 1 · 低危 1 · 确认 0 · 误报 0 · 已复核 0/2', 'key': 'file:src/a.py', 'expanded': 'true', 'cards': 2},
            {'text': 'src/z.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'file:src/z.py', 'expanded': 'true', 'cards': 1},
        ],
    }
    assert result['collapsed'] == {
        'count': '1',
        'groups': [
            {'text': 'src/a.py · 2 条 · 高危 1 · 低危 1 · 确认 0 · 误报 0 · 已复核 0/2', 'key': 'file:src/a.py', 'expanded': 'false', 'cards': 0},
            {'text': 'src/z.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'file:src/z.py', 'expanded': 'true', 'cards': 1},
        ],
    }
    assert result['filtered'] == {
        'count': '1',
        'groups': [
            {'text': 'src/a.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'file:src/a.py', 'expanded': 'false', 'cards': 0},
            {'text': 'src/z.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'file:src/z.py', 'expanded': 'true', 'cards': 1},
        ],
    }
    assert result['ruleMode'] == {
        'count': '2',
        'groups': [
            {'text': 'lg.rule.b · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'rule:lg.rule.b', 'expanded': 'true', 'cards': 1},
            {'text': 'lg.rule.z · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'key': 'rule:lg.rule.z', 'expanded': 'true', 'cards': 1},
        ],
    }


def test_ui_issue_collapse_all_expand_all_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', disabled: true, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path, rule, severity) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: rule, locations: [{path, line: String(id.charCodeAt(0) - 96)}]
      });
      state.audit = {issues: [
        issue('a', 'src/a.py', 'lg.rule.b', 'high'),
        issue('b', 'src/b.py', 'lg.rule.a', 'low'),
        issue('c', 'src/a.py', 'lg.rule.c', 'high')
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups.clear();
      updateIssueGroupBulkButtons();
      const flatButtons = {
        collapse: document.getElementById('issue-collapse-all').disabled,
        expand: document.getElementById('issue-expand-all').disabled
      };
      state.issueGroupMode = 'file';
      updateIssueGroupBulkButtons();
      const fileButtons = {
        collapse: document.getElementById('issue-collapse-all').disabled,
        expand: document.getElementById('issue-expand-all').disabled
      };
      setAllIssueGroupsCollapsed(true);
      state.visibleIssueIds = issueDisplayItems().map((item) => item.id);
      state.selectedIssues = new Set(['issue-a', 'issue-b']);
      const collapsed = {
        items: issueDisplayItems().map((item) => item.id),
        keys: [...state.issueCollapsedGroups].sort(),
        selected: selectedVisibleIssueIds()
      };
      state.severity = 'high';
      const filteredWhileCollapsed = issueDisplayItems().map((item) => item.id);
      setAllIssueGroupsCollapsed(false);
      const expanded = issueDisplayItems().map((item) => item.id);
      state.issueGroupMode = 'rule';
      setAllIssueGroupsCollapsed(true);
      const ruleKeys = [...state.issueCollapsedGroups].sort();
      state.issueGroupMode = 'file';
      setAllIssueGroupsCollapsed(false);
      return {
        flatButtons, fileButtons, collapsed, filteredWhileCollapsed, expanded, ruleKeys,
        keysAfterFileExpand: [...state.issueCollapsedGroups].sort()
      };
    ''')
    assert result == {
        'flatButtons': {'collapse': True, 'expand': True},
        'fileButtons': {'collapse': False, 'expand': False},
        'collapsed': {
            'items': [],
            'keys': ['file:src/a.py', 'file:src/b.py'],
            'selected': [],
        },
        'filteredWhileCollapsed': [],
        'expanded': ['issue-a', 'issue-c'],
        'ruleKeys': ['rule:lg.rule.b', 'rule:lg.rule.c'],
        'keysAfterFileExpand': ['rule:lg.rule.b', 'rule:lg.rule.c'],
    }


def test_ui_issue_collapse_all_render_keeps_group_titles():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: 'lg.rule.a', locations: [{path, line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'src/z.py'), issue('b', 'src/a.py')]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      const snapshot = () => {
        const list = document.getElementById('issues-list');
        return {
          count: document.getElementById('filtered-count').textContent,
          groups: list.items.map((section) => ({
            text: section.children[0]?.textContent,
            expanded: section.children[0]?.attrs['aria-expanded'],
            cards: section.children.slice(1).filter((child) => String(child.className || '').includes('issue-card')).length
          }))
        };
      };
      setAllIssueGroupsCollapsed(true);
      renderIssues();
      const collapsed = snapshot();
      setAllIssueGroupsCollapsed(false);
      renderIssues();
      const expanded = snapshot();
      return {collapsed, expanded};
    ''')
    assert result == {
        'collapsed': {
            'count': '0',
            'groups': [
                {'text': 'src/a.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'expanded': 'false', 'cards': 0},
                {'text': 'src/z.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'expanded': 'false', 'cards': 0},
            ],
        },
        'expanded': {
            'count': '2',
            'groups': [
                {'text': 'src/a.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'expanded': 'true', 'cards': 1},
                {'text': 'src/z.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1', 'expanded': 'true', 'cards': 1},
            ],
        },
    }


def test_ui_issue_group_review_progress_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', disabled: false, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: 'lg.rule.a', review, locations: [{path: `src/${id}.py`, line: '7'}]
      });
      const confirmed = issue('a', 'confirmed');
      const falsePositive = issue('b', 'false_positive');
      const unreviewed = issue('c', 'unreviewed');
      state.audit = {issues: [confirmed, falsePositive, unreviewed]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      const allReviewed = issueGroupLabel('src/a.py', [confirmed, falsePositive]);
      const noneReviewed = issueGroupLabel('src/c.py', [unreviewed]);
      state.reviews.set('issue-c', 'confirmed');
      const afterReview = issueGroupLabel('src/c.py', [unreviewed]);
      state.issueCollapsedGroups.add('file:src/a.py');
      state.issueCollapsedGroups.add('file:src/b.py');
      const display = issueDisplayItems();
      return {
        allReviewed, noneReviewed, afterReview,
        display: display.map((item) => item.id),
        progress: issueGroupReviewProgress(display)
      };
    ''')
    assert result == {
        'allReviewed': 'src/a.py · 2 条 · 高危 2 · 确认 1 · 误报 1 · 已复核 2/2',
        'noneReviewed': 'src/c.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1',
        'afterReview': 'src/c.py · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1',
        'display': ['issue-c'],
        'progress': {'reviewed': 1, 'total': 1},
    }


def test_ui_issue_group_review_progress_render_updates():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, severity, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: 'lg.rule.a', review, locations: [{path: `src/${id}.py`, line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'high', 'confirmed'), issue('b', 'high', 'unreviewed')]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      const titles = () => document.getElementById('issues-list').items
        .map((section) => section.children[0]?.textContent);
      renderIssues();
      const initial = titles();
      state.reviews.set('issue-b', 'false_positive');
      renderIssues();
      const reviewed = titles();
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsed = titles();
      state.severity = 'high';
      renderIssues();
      const filtered = titles();
      return {initial, reviewed, collapsed, filtered};
    ''')
    assert result == {
        'initial': ['src/a.py · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1', 'src/b.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1'],
        'reviewed': ['src/a.py · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1', 'src/b.py · 1 条 · 高危 1 · 确认 0 · 误报 1 · 已复核 1/1'],
        'collapsed': ['src/a.py · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1', 'src/b.py · 1 条 · 高危 1 · 确认 0 · 误报 1 · 已复核 1/1'],
        'filtered': ['src/a.py · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1', 'src/b.py · 1 条 · 高危 1 · 确认 0 · 误报 1 · 已复核 1/1'],
    }


def test_ui_issue_group_severity_stats_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      const issue = (id, severity) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: 'lg.rule.a', review: 'unreviewed', locations: [{path: 'src/a.py', line: '7'}]
      });
      const items = [
        issue('a', 'low'), issue('b', 'high'), issue('c', 'critical'),
        issue('d', 'medium'), issue('e', 'info'), issue('f', 'unknown'), issue('g', 'critical')
      ];
      return {
        stats: issueGroupSeverityStats(items),
        label: issueGroupLabel('src/a.py', items)
      };
    ''')
    assert result == {
        'stats': '严重 2 · 高危 1 · 中危 1 · 低危 1 · 提示 1 · 未分级 1',
        'label': 'src/a.py · 7 条 · 严重 2 · 高危 1 · 中危 1 · 低危 1 · 提示 1 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/7',
    }


def test_ui_issue_group_severity_stats_render_updates():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, severity, rule) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        rule_id: rule, review: 'unreviewed', locations: [{path: 'src/a.py', line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [
          issue('a', 'critical', 'lg.rule.a'), issue('b', 'high', 'lg.rule.a'),
          issue('c', 'low', 'lg.rule.b'), issue('d', 'unknown', 'lg.rule.b')
        ]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      const titles = () => document.getElementById('issues-list').items
        .map((section) => section.children[0]?.textContent);
      renderIssues();
      const initial = titles();
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsed = titles();
      state.severity = 'high';
      renderIssues();
      const filtered = titles();
      state.severity = 'all';
      state.issueGroupMode = 'rule';
      renderIssues();
      const byRule = titles();
      state.reviews.set('issue-a', 'confirmed');
      renderIssues();
      const reviewed = titles();
      return {initial, collapsed, filtered, byRule, reviewed};
    ''')
    assert result == {
        'initial': ['src/a.py · 4 条 · 严重 1 · 高危 1 · 低危 1 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/4'],
        'collapsed': ['src/a.py · 4 条 · 严重 1 · 高危 1 · 低危 1 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/4'],
        'filtered': ['src/a.py · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1'],
        'byRule': [
            'lg.rule.a · 2 条 · 严重 1 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/2',
            'lg.rule.b · 2 条 · 低危 1 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/2',
        ],
        'reviewed': [
            'lg.rule.a · 2 条 · 严重 1 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/2',
            'lg.rule.b · 2 条 · 低危 1 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/2',
        ],
    }


def test_ui_group_export_helpers():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      const issue = (id, line) => ({
        id, title: `Finding ${id}`, severity: 'high', category: 'other',
        review: 'unreviewed', locations: line ? [{path: 'src/a.py', line}] : []
      });
      const group = {name: 'src/a.py', items: [issue('issue-a', '11'), issue('issue-b', '')]};
      const invalidGroup = {name: 'src/x.py', items: [issue('issue-x', '')]};
      const key = issueGroupKey('file', group.name);
      state.ready = true;
      state.audit = {status: 'completed'};
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.exportingFilteredCsv = false;
      const initial = issueGroupExportDisabled(group, key);
      const ids = issueGroupExportIds(group);
      const filename = groupCsvFilename('audit/1', 'file', group.name);
      state.issueCollapsedGroups.add(key);
      const collapsed = issueGroupExportDisabled(group, key);
      state.issueCollapsedGroups.clear();
      state.exportingFilteredCsv = true;
      const exporting = issueGroupExportDisabled(group, key);
      state.exportingFilteredCsv = false;
      state.ready = false;
      const notReady = issueGroupExportDisabled(group, key);
      state.ready = true;
      const invalid = issueGroupExportDisabled(invalidGroup, issueGroupKey('file', invalidGroup.name));
      return {initial, ids, filename, collapsed, exporting, notReady, invalid};
    ''')
    assert result == {
        'initial': False,
        'ids': ['issue-a', 'issue-b'],
        'filename': 'localguard-audit_1-group-file-src_a.py.csv',
        'collapsed': True,
        'exporting': True,
        'notReady': True,
        'invalid': True,
    }


def test_ui_group_export_button_render_and_click():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const captured = [];
      exportGroupCsv = (...args) => { captured.push(args.slice(0, 4)); };
      const issue = (id, line) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: 'lg.rule.a', review: 'unreviewed',
        locations: line ? [{path: 'src/a.py', line}] : []
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', '11'), issue('b', '22')]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      renderIssues();
      const list = document.getElementById('issues-list');
      const initial = list.items.map((section) => ({
        text: section.children[0]?.textContent,
        exportText: section.children[1]?.textContent,
        disabled: section.children[1]?.disabled
      }));
      list.items[0].children[1].listeners.click();
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsedDisabled = document.getElementById('issues-list').items[0].children[1].disabled;
      return {initial, captured, collapsedDisabled};
    ''')
    assert result == {
        'initial': [
            {
                'text': 'src/a.py · 2 条 · 高危 2 · 确认 0 · 误报 0 · 已复核 0/2',
                'exportText': '导出本组',
                'disabled': False,
            }
        ],
        'captured': [['audit-1', 'file', 'src/a.py', ['issue-a', 'issue-b']]],
        'collapsedDisabled': True,
    }


def test_ui_group_export_uses_post_and_group_filename():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, dataset: {}, attrs: {}, listeners: {},
          classList: {toggle() {}, remove() {}, add() {}},
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; },
          click() { this.clicked = true; },
          remove() { this.removed = true; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { globalThis.document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const calls = [];
      request = async (url, options) => { calls.push({url, options}); return {blob: {size: 7}}; };
      globalThis.URL = {createObjectURL: () => 'blob:group', revokeObjectURL: () => {}};
      alertIn = () => {};
      announce = () => {};
      updateControls = () => {};
      renderIssues = () => {};
      state.ready = true;
      state.audit = {status: 'completed'};
      state.exportingFilteredCsv = false;
      const button = makeElement('button');
      await exportGroupCsv('audit-1', 'file', 'src/a.py', ['issue-a', 'issue-b'], button);
      return {
        calls,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: document.activeElement === button,
        exporting: state.exportingFilteredCsv
      };
    })();
    ''')
    assert result == {
        'calls': [{
            'url': '/api/audits/audit-1/export.csv',
            'options': {
                'method': 'POST',
                'body': {'issue_ids': ['issue-a', 'issue-b']},
                'blob': True,
            },
        }],
        'download': 'localguard-audit-1-group-file-src_a.py.csv',
        'clicked': True,
        'removed': True,
        'focused': True,
        'exporting': False,
    }


def test_ui_issue_group_summary_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', hidden: true, textContent: '', dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, severity, path, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        review, locations: [{path, line: '7'}]
      });
      state.audit = {issues: [
        issue('a', 'critical', 'src/a.py', 'confirmed'),
        issue('b', 'low', 'src/a.py', 'unreviewed'),
        issue('c', 'high', 'src/c.py', 'unreviewed')
      ]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups.clear();
      const flat = issueGroupSummaryText();
      state.issueGroupMode = 'file';
      const all = issueGroupSummaryText();
      state.issueCollapsedGroups.add('file:src/a.py');
      const collapsed = issueGroupSummaryText();
      setAllIssueGroupsCollapsed(false);
      const expanded = issueGroupSummaryText();
      state.issueCollapsedGroups.add('rule:lg.rule.a');
      const modeIsolated = issueGroupSummaryText();
      state.issueCollapsedGroups.clear();
      state.severity = 'high';
      const filtered = issueGroupSummaryText();
      state.severity = 'all';
      state.reviews.set('issue-c', 'confirmed');
      const reviewed = issueGroupSummaryText();
      return {flat, all, collapsed, expanded, modeIsolated, filtered, reviewed};
    ''')
    assert result == {
        'flat': '',
        'all': '分组 2 · 可见 3 · 已复核 1 · 未复核 2 · 确认 1 · 误报 0 · 严重 1 · 高危 1 · 低危 1',
        'collapsed': '分组 2 · 折叠 1 · 可见 1 · 已复核 0 · 未复核 1 · 确认 0 · 误报 0 · 高危 1',
        'expanded': '分组 2 · 可见 3 · 已复核 1 · 未复核 2 · 确认 1 · 误报 0 · 严重 1 · 高危 1 · 低危 1',
        'modeIsolated': '分组 2 · 可见 3 · 已复核 1 · 未复核 2 · 确认 1 · 误报 0 · 严重 1 · 高危 1 · 低危 1',
        'filtered': '分组 1 · 可见 1 · 已复核 0 · 未复核 1 · 确认 0 · 误报 0 · 高危 1',
        'reviewed': '分组 2 · 可见 3 · 已复核 2 · 未复核 1 · 确认 2 · 误报 0 · 严重 1 · 高危 1 · 低危 1',
    }


def test_ui_issue_group_summary_render_updates():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: true, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, severity, path, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity, category: 'other',
        review, locations: [{path, line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [
          issue('a', 'critical', 'src/a.py', 'confirmed'),
          issue('b', 'low', 'src/a.py', 'unreviewed')
        ]
      };
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = true;
      const summary = () => {
        const el = document.getElementById('issue-group-summary');
        return {
          hidden: el.hidden,
          text: el.textContent,
          exportDisabled: document.getElementById('export-group-summary').disabled,
          includeCollapsed: document.getElementById('include-collapsed-groups').checked,
          checkboxDisabled: document.getElementById('include-collapsed-groups').disabled
        };
      };
      renderIssues();
      const flat = summary();
      state.issueGroupMode = 'file';
      renderIssues();
      const file = summary();
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsed = summary();
      setAllIssueGroupsCollapsed(false);
      renderIssues();
      const expanded = summary();
      state.reviews.set('issue-b', 'false_positive');
      renderIssues();
      const reviewed = summary();
      return {flat, file, collapsed, expanded, reviewed};
    ''')
    assert result == {
        'flat': {'hidden': True, 'text': '', 'exportDisabled': True, 'includeCollapsed': True, 'checkboxDisabled': True},
        'file': {'hidden': False, 'text': '分组 1 · 可见 2 · 已复核 1 · 未复核 1 · 确认 1 · 误报 0 · 严重 1 · 低危 1', 'exportDisabled': False, 'includeCollapsed': True, 'checkboxDisabled': False},
        'collapsed': {'hidden': False, 'text': '分组 1 · 折叠 1 · 可见 0 · 已复核 0 · 未复核 0 · 确认 0 · 误报 0', 'exportDisabled': False, 'includeCollapsed': True, 'checkboxDisabled': False},
        'expanded': {'hidden': False, 'text': '分组 1 · 可见 2 · 已复核 1 · 未复核 1 · 确认 1 · 误报 0 · 严重 1 · 低危 1', 'exportDisabled': False, 'includeCollapsed': True, 'checkboxDisabled': False},
        'reviewed': {'hidden': False, 'text': '分组 1 · 可见 2 · 已复核 2 · 未复核 0 · 确认 1 · 误报 1 · 严重 1 · 低危 1', 'exportDisabled': False, 'includeCollapsed': True, 'checkboxDisabled': False},
    }


def test_ui_issue_group_decision_counts_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      const issue = (id, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: 'high', category: 'other',
        review, locations: [{path: 'src/a.py', line: '7'}]
      });
      const items = [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unknown')
      ];
      state.reviews = new Map();
      return {
        counts: issueGroupDecisionCounts(items),
        label: issueGroupLabel('src/a.py', items)
      };
    ''')
    assert result == {
        'counts': {'confirmed': 1, 'falsePositive': 1},
        'label': 'src/a.py · 4 条 · 高危 4 · 确认 1 · 误报 1 · 已复核 2/4',
    }


def test_ui_group_select_all_helper():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', disabled: true, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      renderIssues = () => {};
      updateControls = () => {};
      const issue = (id) => ({id, title: `Finding ${id}`, severity: 'high',
        category: 'other', locations: [{path: 'src/a.py', line: '7'}]});
      const group = {name: 'src/a.py', items: [issue('issue-a'), issue('issue-b')]};
      const key = issueGroupKey('file', group.name);
      state.ready = true;
      state.audit = {status: 'completed'};
      state.selectedIssues = new Set(['issue-c']);
      const initial = issueGroupSelectAllDisabled(group, key);
      selectAllIssuesInGroup(group);
      const selected = [...state.selectedIssues].sort();
      state.issueCollapsedGroups.add(key);
      const collapsed = issueGroupSelectAllDisabled(group, key);
      state.issueCollapsedGroups.clear();
      state.ready = false;
      const notReady = issueGroupSelectAllDisabled(group, key);
      state.ready = true;
      const empty = issueGroupSelectAllDisabled({name: 'empty', items: []}, 'file:empty');
      return {initial, selected, collapsed, notReady, empty};
    ''')
    assert result == {
        'initial': False,
        'selected': ['issue-a', 'issue-b', 'issue-c'],
        'collapsed': True,
        'notReady': True,
        'empty': True,
    }


def test_ui_group_select_all_render_and_batch_sync():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: 'high', category: 'other',
        review: 'unreviewed', locations: [{path, line: '7'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'src/a.py'), issue('b', 'src/a.py'), issue('c', 'src/c.py')]
      };
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups.clear();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      renderIssues();
      const list = document.getElementById('issues-list');
      const initial = list.items[0].children[2]?.textContent;
      list.items[0].children[2].listeners.click();
      const selected = {
        ids: [...state.selectedIssues].sort(),
        count: document.getElementById('selected-count').textContent,
        selectAllChecked: document.getElementById('select-all-issues').checked,
        batchConfirmDisabled: document.getElementById('batch-confirm').disabled,
        batchFalseDisabled: document.getElementById('batch-false-positive').disabled
      };
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsed = {
        buttonDisabled: document.getElementById('issues-list').items[0].children[2].disabled,
        count: document.getElementById('selected-count').textContent,
        ids: selectedVisibleIssueIds()
      };
      return {initial, selected, collapsed};
    ''')
    assert result == {
        'initial': '全选本组',
        'selected': {
            'ids': ['issue-a', 'issue-b'],
            'count': '2',
            'selectAllChecked': False,
            'batchConfirmDisabled': False,
            'batchFalseDisabled': False,
        },
        'collapsed': {
            'buttonDisabled': True,
            'count': '0',
            'ids': [],
        },
    }


def test_ui_group_summary_csv_generation_and_injection():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', textContent: '', hidden: false, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      const issue = (id, path, line, severityValue, review) => ({
        id: `issue-${id}`, title: `Finding ${id}`, severity: severityValue, category: 'other',
        review, locations: [{path, line}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', '+src/a.py', '11', 'critical', 'confirmed'),
        issue('b', '+src/a.py', '12', 'high', 'false_positive'),
        issue('c', 'src,c.py', '13', 'low', 'unreviewed'),
        issue('d', '=cmd,path', '14', 'medium', 'unreviewed')
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src,c.py']);
      state.reviews = new Map();
      state.ready = true;
      return {
        csv: issueGroupSummaryCsv(),
        withCollapsed: issueGroupSummaryCsv(true),
        filename: groupSummaryCsvFilename('audit/1', 'file'),
        cells: ['=cmd', '+cmd', '-cmd', '@cmd', '\\tcmd', 'plain', 'a,b', 'a"b'].map(csvCell)
      };
    ''')
    assert result['csv'].startswith('\ufeff')
    assert result['csv'].endswith('\r\n')
    assert result['csv'].lstrip('\ufeff').split('\r\n')[0] == '分组,分组模式,审计ID,总数,已复核,未复核,确认,误报,严重,高危,中危,低危,提示,未分级'
    assert result['csv'].split('\r\n')[1] == "'+src/a.py,file,audit-1,2,2,0,1,1,1,1,0,0,0,0"
    assert result['csv'].split('\r\n')[2] == '"\'=cmd,path",file,audit-1,1,0,1,0,0,0,0,1,0,0,0'
    assert 'src,c.py' not in result['csv']
    assert result['withCollapsed'].split('\r\n')[3] == '"src,c.py",file,audit-1,1,0,1,0,0,0,0,0,1,0,0'
    assert result['filename'] == 'localguard-group-summary-audit_1-file.csv'
    assert result['cells'] == [
        "'=cmd", "'+cmd", "'-cmd", "'@cmd", "'\tcmd", 'plain', 'a,b', 'a"b'
    ]


def test_ui_group_summary_csv_disabled_states():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({value: 'all', textContent: '', hidden: false, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      document.getElementById('issue-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'issue-a', title: 'Finding a', severity: 'high', category: 'other',
         review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups.clear();
      state.reviews = new Map();
      state.ready = true;
      const flat = exportGroupSummaryDisabled();
      state.issueGroupMode = 'file';
      const file = exportGroupSummaryDisabled();
      state.issueCollapsedGroups.add('file:src/a.py');
      const collapsed = exportGroupSummaryDisabled();
      state.includeCollapsedGroupsInCsv = true;
      const collapsedIncluded = exportGroupSummaryDisabled();
      state.includeCollapsedGroupsInCsv = false;
      state.issueCollapsedGroups.clear();
      state.audit.status = 'running';
      const active = exportGroupSummaryDisabled();
      state.audit.status = 'completed';
      state.ready = false;
      const notReady = exportGroupSummaryDisabled();
      return {flat, file, collapsed, collapsedIncluded, active, notReady};
    ''')
    assert result == {
        'flat': True,
        'file': False,
        'collapsed': True,
        'collapsedIncluded': False,
        'active': True,
        'notReady': True,
    }


def test_ui_group_summary_csv_download():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: 'all', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'issue-a', title: 'Finding a', severity: 'high', category: 'other',
         rule_id: 'lg.rule.a', review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]},
        {id: 'issue-b', title: 'Finding b', severity: 'low', category: 'other',
         rule_id: 'lg.rule.b', review: 'unreviewed', locations: [{path: 'src/b.py', line: '22'}]}
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set(['rule:lg.rule.b']);
      state.includeCollapsedGroupsInCsv = true;
      state.reviews = new Map();
      state.ready = true;
      downloadGroupSummaryCsv();
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed)
      };
    })();
    ''')
    assert result['content'].startswith('\ufeff')
    assert 'lg.rule.a,rule,audit-1,1,0,1,0,0,0,1,0,0,0,0' in result['content']
    assert 'lg.rule.b,rule,audit-1,1,0,1,0,0,0,0,0,1,0,0' in result['content']
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-group-summary-audit-1-rule.csv'
    assert result['clicked'] is True
    assert result['removed'] is True


def test_ui_group_state_helper_save_load_clear_and_adopt():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = () => ({value: 'all', textContent: '', hidden: false, dataset: {}, attrs: {},
        classList: {toggle() {}, remove() {}, add() {}}, replaceChildren() {}});
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement(),
        querySelectorAll: () => []
      };
      stopPolling = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      pollAudit = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      state.audit = {audit_id: 'old-audit', status: 'completed', issues: []};
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set(['rule:old']);
      saveIssueGroupState();
      const savedOld = JSON.parse(localStorage.getItem(issueGroupStateKey('old-audit')));
      localStorage.setItem(issueGroupStateKey('new-audit'), JSON.stringify({
        mode: 'file', collapsed: ['file:new']
      }));
      localStorage.setItem(issueGroupStateKey('bad-audit'), '{invalid');
      const invalid = loadIssueGroupState('bad-audit');
      adoptAudit({audit_id: 'new-audit', status: 'completed', issues: []});
      return {
        savedOld,
        invalid,
        oldAfter: localStorage.getItem(issueGroupStateKey('old-audit')),
        newMode: state.issueGroupMode,
        newCollapsed: [...state.issueCollapsedGroups],
        newSaved: localStorage.getItem(issueGroupStateKey('new-audit'))
      };
    ''')
    assert result == {
        'savedOld': {'mode': 'rule', 'collapsed': ['rule:old']},
        'invalid': None,
        'oldAfter': '{"mode":"rule","collapsed":["rule:old"]}',
        'newMode': 'file',
        'newCollapsed': ['file:new'],
        'newSaved': '{"mode":"file","collapsed":["file:new"]}',
    }


def test_ui_group_state_saved_on_render():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0,
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('issue-search').value = '';
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [
          {id: 'issue-a', title: 'Finding a', severity: 'high', category: 'other',
           review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]}
        ]
      };
      state.severity = 'all';
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set(['rule:lg.rule.a']);
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      renderIssues();
      return JSON.parse(localStorage.getItem(issueGroupStateKey('audit-1')));
    ''')
    assert result == {'mode': 'rule', 'collapsed': ['rule:lg.rule.a']}


def test_ui_filter_state_helper_save_load_restore_and_clear():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const optionValues = (...values) => values.map((value) => ({value}));
      const elements = {
        'issue-search': {value: '', tagName: 'INPUT'},
        'review-filter': {value: 'all', tagName: 'SELECT', options: optionValues('all', 'unreviewed', 'confirmed')},
        'triage-filter': {value: 'all', tagName: 'SELECT', options: optionValues('all', 'likely_true')},
        'rule-filter': {value: 'all', tagName: 'SELECT', options: optionValues('all', 'lg.rule.a')},
        'scanner-filter': {value: 'all', tagName: 'SELECT', options: optionValues('all', 'semgrep')}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = {id, value: 'all', tagName: 'SELECT', options: [],
              classList: {toggle() {}, remove() {}, add() {}}, replaceChildren() {}};
          }
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      stopPolling = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      pollAudit = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      state.audit = {audit_id: 'old-audit', status: 'completed', issues: []};
      state.severity = 'high';
      state.issueGroupMode = 'file';
      state.unreviewedOnly = true;
      elements['issue-search'].value = 'token';
      elements['review-filter'].value = 'unreviewed';
      elements['triage-filter'].value = 'all';
      elements['rule-filter'].value = 'lg.rule.a';
      elements['scanner-filter'].value = 'semgrep';
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('old-audit')));
      localStorage.setItem(issueFilterStateKey('new-audit'), JSON.stringify({
        severity: 'bogus', review: '__bad__', triage: 'all', rule_id: 'all',
        scanner: 'all', search: 42, mode: 'bad'
      }));
      localStorage.setItem(issueGroupStateKey('new-audit'), JSON.stringify({mode: 'file', collapsed: []}));
      adoptAudit({audit_id: 'new-audit', status: 'completed', issues: []});
      return {
        saved,
        oldAfter: localStorage.getItem(issueFilterStateKey('old-audit')),
        restored: {
          severity: state.severity,
          review: elements['review-filter'].value,
          triage: elements['triage-filter'].value,
          rule_id: elements['rule-filter'].value,
          scanner: elements['scanner-filter'].value,
              search: elements['issue-search'].value,
              mode: state.issueGroupMode,
              sort: state.issueSort,
              unreviewedOnly: state.unreviewedOnly
        }
      };
    ''')
    assert result == {
        'saved': {
            'severity': 'high', 'review': 'unreviewed', 'triage': 'all',
            'rule_id': 'lg.rule.a', 'scanner': 'semgrep',
                'search': '{"path":"token","title":""}', 'groupSummary': '',
                'mode': 'file', 'sort': 'risk', 'unreviewedOnly': True
        },
        'oldAfter': None,
        'restored': {
            'severity': 'all', 'review': 'all', 'triage': 'all',
            'rule_id': 'all', 'scanner': 'all', 'search': '', 'mode': 'file',
            'sort': 'risk', 'unreviewedOnly': False
        },
    }


def test_ui_filter_state_saved_on_render():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({
        id, title: `Finding ${id}`, severity: 'low', category: 'other',
        rule_id: 'lg.rule.a', scanner: 'semgrep', review: 'unreviewed',
        locations: [{path: 'src/a.py', line: '11'}]
      });
      state.audit = {
        audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('issue-a')]
      };
      state.severity = 'low';
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = true;
      state.issueSort = 'file';
      document.getElementById('issue-search').value = 'needle';
      document.getElementById('review-filter').value = 'unreviewed';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'lg.rule.a';
      document.getElementById('scanner-filter').value = 'semgrep';
      renderIssues();
      return JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
    ''')
    assert result == {
        'severity': 'low', 'review': 'unreviewed', 'triage': 'all',
        'rule_id': 'lg.rule.a', 'scanner': 'semgrep',
        'search': '{"path":"needle","title":""}',
        'groupSummary': '分组 0 · 可见 0 · 已复核 0 · 未复核 0 · 确认 0 · 误报 0',
        'mode': 'rule', 'sort': 'file', 'unreviewedOnly': True
    }


def test_ui_unreviewed_only_queue_filter_helper():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severity, review, rule) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity, category: 'other', rule_id: rule,
        scanner: 'semgrep', review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'high', 'unreviewed', 'lg.rule.a'),
        issue('b', 'low', 'unreviewed', 'lg.rule.b'),
        issue('c', 'high', 'confirmed', 'lg.rule.c')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      const ids = () => visibleIssues().map((item) => item.id);
      const all = ids();
      state.unreviewedOnly = true;
      const queue = ids();
      state.severity = 'high';
      const highQueue = ids();
      elements['review-filter'].value = 'confirmed';
      const conflictingReview = ids();
      elements['review-filter'].value = 'all';
      state.severity = 'all';
      elements['issue-search'].value = 'b';
      const searchedQueue = ids();
      elements['issue-search'].value = '';
      state.severity = 'all';
      state.unreviewedOnly = false;
      const restoredAll = ids();
      return {all, queue, highQueue, conflictingReview, searchedQueue, restoredAll};
    ''')
    assert result == {
        'all': ['a' * 32, 'b' * 32, 'c' * 32],
        'queue': ['a' * 32, 'b' * 32],
        'highQueue': ['a' * 32],
        'conflictingReview': [],
        'searchedQueue': ['b' * 32],
        'restoredAll': ['a' * 32, 'b' * 32, 'c' * 32],
    }


def test_ui_unreviewed_only_queue_render_and_reset_on_adopt():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      stopPolling = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      pollAudit = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      const issue = (id, severity, review) => ({
        id, title: `Finding ${id}`, severity, category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      const setCommonState = () => {
        state.severity = 'all';
        state.issueGroupMode = 'file';
        state.issueCollapsedGroups = new Set();
        state.ready = true;
        state.batchReviewing = false;
        state.selectedIssues = new Set();
        state.expandedIssues = new Set();
        state.reviews = new Map();
        state.reviewNotes = new Map();
        state.reviewMeta = new Map();
        state.reviewHistory = new Map();
        state.reviewHistoryLoading = new Set();
        state.noteDrafts = new Map();
        state.reviewPending = new Set();
        state.reviewErrors = new Map();
        state.changedFiles = new Set();
        state.exportingFilteredCsv = false;
        state.includeCollapsedGroupsInCsv = false;
        document.getElementById('issue-search').value = '';
        document.getElementById('review-filter').value = 'all';
        document.getElementById('triage-filter').value = 'all';
        document.getElementById('rule-filter').value = 'all';
        document.getElementById('scanner-filter').value = 'all';
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a' * 32, 'high', 'unreviewed'), issue('b' * 32, 'low', 'confirmed')
      ]};
      setCommonState();
      state.unreviewedOnly = true;
      renderIssues();
      const queued = {
        count: document.getElementById('filtered-count').textContent,
        summary: document.getElementById('issue-group-summary').textContent,
        checkbox: document.getElementById('unreviewed-only').checked
      };
      adoptAudit({audit_id: 'audit-2', status: 'completed', issues: [
        issue('c' * 32, 'high', 'unreviewed')
      ]});
      setCommonState();
      renderIssues();
      const reset = {
        count: document.getElementById('filtered-count').textContent,
        checkbox: document.getElementById('unreviewed-only').checked
      };
      return {queued, reset};
    ''')
    assert result == {
        'queued': {
            'count': '1',
            'summary': '分组 1 · 可见 1 · 已复核 0 · 未复核 1 · 确认 0 · 误报 0 · 高危 1',
            'checkbox': True,
        },
        'reset': {'count': '1', 'checkbox': False},
    }


def test_ui_review_progress_helper_ignores_queue_toggle():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severity, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity, category: 'other',
        rule_id: `lg.rule.${id}`, scanner: 'semgrep', review,
        locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'high', 'confirmed'), issue('b', 'low', 'unreviewed'),
        issue('c', 'high', 'unreviewed')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      const all = issueReviewProgress();
      state.unreviewedOnly = true;
      const queue = issueReviewProgress();
      state.severity = 'high';
      const high = issueReviewProgress();
      state.severity = 'all';
      elements['review-filter'].value = 'confirmed';
      const confirmed = issueReviewProgress();
      elements['review-filter'].value = 'all';
      state.reviews.set('c'.repeat(32), 'confirmed');
      const afterReview = issueReviewProgress();
      return {all, queue, high, confirmed, afterReview};
    ''')
    assert result == {
        'all': {'reviewed': 1, 'total': 3, 'percent': 33},
        'queue': {'reviewed': 1, 'total': 3, 'percent': 33},
        'high': {'reviewed': 1, 'total': 2, 'percent': 50},
        'confirmed': {'reviewed': 1, 'total': 1, 'percent': 100},
        'afterReview': {'reviewed': 2, 'total': 3, 'percent': 67},
    }


def test_ui_review_progress_render_refreshes_after_batch_review():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: `lg.rule.${id}`, scanner: 'semgrep', review,
        locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'confirmed'), issue('b', 'unreviewed')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = true;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      const progressElement = document.getElementById('issue-review-progress');
      progressElement.attrs.role = 'progressbar';
      progressElement.attrs['aria-label'] = '复核完成进度';
      const snapshot = () => ({
        label: document.getElementById('issue-review-progress-label').textContent,
        value: document.getElementById('issue-review-progress').value,
        role: document.getElementById('issue-review-progress').getAttribute('role'),
        ariaLabel: document.getElementById('issue-review-progress').getAttribute('aria-label'),
        ariaNow: document.getElementById('issue-review-progress').getAttribute('aria-valuenow'),
        ariaText: document.getElementById('issue-review-progress').getAttribute('aria-valuetext'),
        percent: document.getElementById('issue-review-progress-percent').textContent,
        visibleCount: document.getElementById('filtered-count').textContent
      });
      renderIssues();
      const initial = snapshot();
      state.reviews.set('b'.repeat(32), 'confirmed');
      renderIssues();
      const afterBatchReview = snapshot();
      return {initial, afterBatchReview};
    ''')
    assert result == {
        'initial': {
            'label': '已复核 1 / 总数 2', 'value': 50, 'role': 'progressbar',
            'ariaLabel': '复核完成进度', 'ariaNow': '50', 'ariaText': '50%',
            'percent': '50%', 'visibleCount': '1',
        },
        'afterBatchReview': {
            'label': '已复核 2 / 总数 2', 'value': 100, 'role': 'progressbar',
            'ariaLabel': '复核完成进度', 'ariaNow': '100', 'ariaText': '100%',
            'percent': '100%', 'visibleCount': '0',
        },
    }


def test_ui_review_progress_excludes_collapsed_groups():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, review, path, rule) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: rule, scanner: 'semgrep', review,
        locations: [{path, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed', 'src/a.py', 'lg.rule.a'),
        issue('b', 'unreviewed', 'src/b.py', 'lg.rule.b'),
        issue('c', 'unreviewed', 'src/c.py', 'lg.rule.c')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      const fileCollapsed = issueReviewProgress();
      state.unreviewedOnly = true;
      const queueWithFileCollapse = issueReviewProgress();
      state.unreviewedOnly = false;
      state.issueCollapsedGroups.clear();
      const fileExpanded = issueReviewProgress();
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set(['rule:lg.rule.b']);
      const ruleCollapsed = issueReviewProgress();
      return {fileCollapsed, queueWithFileCollapse, fileExpanded, ruleCollapsed};
    ''')
    assert result == {
        'fileCollapsed': {'reviewed': 0, 'total': 2, 'percent': 0},
        'queueWithFileCollapse': {'reviewed': 0, 'total': 2, 'percent': 0},
        'fileExpanded': {'reviewed': 1, 'total': 3, 'percent': 33},
        'ruleCollapsed': {'reviewed': 1, 'total': 2, 'percent': 50},
    }


def test_ui_queue_list_csv_helper_and_disabled_state():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      globalThis.window = {TriageStatus: {statusOf: (triage) => triage?.triage_status || 'none'}};
      const issue = (id, review, path, line, severity, rule, scanner, triageStatus) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity, category: 'other',
        rule_id: rule, scanner, review, triage: {triage_status: triageStatus},
        locations: [{path, line}]
      });
      state.audit = {audit_id: 'audit/1', status: 'completed', issues: [
        issue('a', 'unreviewed', 'src/a.py', '11', 'high', 'lg.rule.a', 'semgrep', 'scored'),
        issue('b', 'confirmed', 'src/b.py', '22', 'low', 'lg.rule.b', 'gitleaks', 'abstained'),
        issue('c', 'unreviewed', '=cmd,c.py', '33', 'critical', 'lg.rule.c', 'semgrep', 'uncertain')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.ready = true;
      const allRows = queueListCsvRows();
      state.unreviewedOnly = true;
      const queueRows = queueListCsvRows();
      elements['issue-search'].value = 'not-found';
      const emptyDisabled = exportQueueListDisabled();
      elements['issue-search'].value = '';
      const readyDisabled = exportQueueListDisabled();
      state.ready = false;
      const notReadyDisabled = exportQueueListDisabled();
      return {
        allRows, queueRows, emptyDisabled, readyDisabled, notReadyDisabled,
        filename: queueListCsvFilename('audit/1')
      };
    ''')
    assert result['allRows'] == [
        ['issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status', 'triage_status'],
        ['a' * 32, 'lg.rule.a', 'semgrep', 'src/a.py', '11', 'high', 'unreviewed', 'scored'],
        ['b' * 32, 'lg.rule.b', 'gitleaks', 'src/b.py', '22', 'low', 'confirmed', 'abstained'],
        ['c' * 32, 'lg.rule.c', 'semgrep', '=cmd,c.py', '33', 'critical', 'unreviewed', 'uncertain'],
    ]
    assert result['queueRows'] == [
        ['issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status', 'triage_status'],
        ['a' * 32, 'lg.rule.a', 'semgrep', 'src/a.py', '11', 'high', 'unreviewed', 'scored'],
        ['c' * 32, 'lg.rule.c', 'semgrep', '=cmd,c.py', '33', 'critical', 'unreviewed', 'uncertain'],
    ]
    assert result['filename'] == 'localguard-audit_1-queue.csv'
    assert result['emptyDisabled'] is True
    assert result['readyDisabled'] is False
    assert result['notReadyDisabled'] is True


def test_ui_queue_list_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: 'all', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:queue', revokeObjectURL: () => {}};
      globalThis.window = {TriageStatus: {statusOf: () => 'none'}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         rule_id: 'lg.rule.a', scanner: 'semgrep', review: 'unreviewed',
         locations: [{path: 'src/a.py', line: '11'}]},
        {id: 'b'.repeat(32), title: 'Finding b', severity: 'low', category: 'other',
         rule_id: 'lg.rule.b', scanner: 'gitleaks', review: 'confirmed',
         locations: [{path: 'src/b.py', line: '22'}]}
      ]};
      state.severity = 'all';
      state.unreviewedOnly = true;
      state.reviews = new Map();
      state.ready = true;
      const button = makeElement('button');
      downloadQueueListCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == (
        '\ufeffissue_id,rule_id,scanner,path,line,severity,review_status,triage_status\r\n'
        + 'a' * 32 + ',lg.rule.a,semgrep,src/a.py,11,high,unreviewed,none\r\n'
    )
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-queue.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_unreviewed_only_filter_state_restore_and_clear():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {
        'unreviewed-only': {checked: false},
        'severity-filters': {querySelectorAll: () => []}
      };
      const makeElement = () => ({
        value: 'all', checked: false, classList: {toggle() {}, remove() {}, add() {}},
        replaceChildren() {}
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = makeElement();
          return elements[id];
        },
        createElement: () => makeElement(),
        querySelectorAll: () => []
      };
      stopPolling = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      pollAudit = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      announce = () => {};
      schedulePills = () => {};
      renderIssues = () => {};
      const baseState = {
        severity: 'all', review: 'all', triage: 'all', rule_id: 'all',
        scanner: 'all', search: '', mode: 'flat'
      };
      localStorage.setItem(issueFilterStateKey('audit-a'), JSON.stringify({
        ...baseState, unreviewedOnly: true
      }));
      localStorage.setItem(issueFilterStateKey('audit-b'), JSON.stringify({
        ...baseState, unreviewedOnly: false
      }));
      adoptAudit({audit_id: 'audit-a', status: 'completed', issues: []});
      const auditA = {
        state: state.unreviewedOnly,
        checkbox: elements['unreviewed-only'].checked
      };
      adoptAudit({audit_id: 'audit-b', status: 'completed', issues: []});
      const auditB = {
        state: state.unreviewedOnly,
        checkbox: elements['unreviewed-only'].checked
      };
      setUnreviewedOnly(true);
      saveIssueFilterState();
      setUnreviewedOnly(false);
      saveIssueFilterState();
      const cleared = {
        state: state.unreviewedOnly,
        checkbox: elements['unreviewed-only'].checked,
        saved: JSON.parse(localStorage.getItem(issueFilterStateKey('audit-b'))).unreviewedOnly
      };
      return {auditA, auditB, cleared};
    ''')
    assert result == {
        'auditA': {'state': True, 'checkbox': True},
        'auditB': {'state': False, 'checkbox': False},
        'cleared': {'state': False, 'checkbox': False, 'saved': False},
    }


def test_ui_severity_review_progress_helper():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severityValue, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue, category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'critical', 'confirmed'), issue('b', 'critical', 'unreviewed'),
        issue('c', 'high', 'unreviewed'), issue('d', 'medium', 'confirmed'),
        issue('e', 'low', 'unreviewed'), issue('f', 'info', 'confirmed'),
        issue('g', 'unknown', 'unreviewed')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      const all = issueSeverityReviewProgress();
      state.unreviewedOnly = true;
      const queue = issueSeverityReviewProgress();
      state.unreviewedOnly = false;
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      const collapsed = issueSeverityReviewProgress();
      return {all, queue, collapsed};
    ''')
    expected_all = [
        {'severity': 'critical', 'label': '严重', 'reviewed': 1, 'total': 2, 'percent': 50},
        {'severity': 'high', 'label': '高危', 'reviewed': 0, 'total': 1, 'percent': 0},
        {'severity': 'medium', 'label': '中危', 'reviewed': 1, 'total': 1, 'percent': 100},
        {'severity': 'low', 'label': '低危', 'reviewed': 0, 'total': 1, 'percent': 0},
        {'severity': 'info', 'label': '提示', 'reviewed': 1, 'total': 1, 'percent': 100},
        {'severity': 'unknown', 'label': '未分级', 'reviewed': 0, 'total': 1, 'percent': 0},
    ]
    expected_collapsed = [dict(row) for row in expected_all]
    expected_collapsed[0] = {
        'severity': 'critical', 'label': '严重', 'reviewed': 0, 'total': 1, 'percent': 0
    }
    assert result['all'] == expected_all
    assert result['queue'] == expected_all
    assert result['collapsed'] == expected_collapsed


def test_ui_severity_review_progress_render():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: 'all', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll(selector) {
          return selector === '[data-focus-key]'
            ? this.items.filter((item) => item.dataset.focusKey)
            : [];
        },
        contains(node) { return this.items.includes(node); },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        removeAttribute(name) { delete this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, severityValue, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue, category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'critical', 'confirmed'), issue('b', 'high', 'unreviewed')]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = true;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const root = document.getElementById('severity-review-progress');
      const first = root.children[0];
      const second = root.children[1];
      return {
        rowCount: root.children.length,
        firstLabel: first.children[0].textContent,
        firstValue: first.children[1].value,
        firstRole: first.children[1].getAttribute('role'),
        firstAriaLabel: first.children[1].getAttribute('aria-label'),
        firstAriaText: first.children[1].getAttribute('aria-valuetext'),
        firstPercent: first.children[2].textContent,
        secondLabel: second.children[0].textContent,
        secondValue: second.children[1].value
      };
    ''')
    assert result == {
        'rowCount': 6,
        'firstLabel': '严重 1/1',
        'firstValue': 100,
        'firstRole': 'progressbar',
        'firstAriaLabel': '严重复核进度',
        'firstAriaText': '严重 已复核 1 / 总数 1，100%',
        'firstPercent': '100%',
        'secondLabel': '高危 0/1',
        'secondValue': 0,
    }


def test_ui_severity_progress_csv_helper_and_disabled_state():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severityValue, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue, category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit/1', status: 'completed', issues: [
        issue('a', 'critical', 'confirmed'), issue('b', 'high', 'unreviewed'),
        issue('c', 'medium', 'confirmed'), issue('d', 'low', 'unreviewed'),
        issue('e', 'info', 'confirmed'), issue('f', 'unknown', 'unreviewed')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      const allRows = severityProgressCsvRows();
      state.unreviewedOnly = true;
      const queueRows = severityProgressCsvRows();
      state.unreviewedOnly = false;
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      const collapsedRows = severityProgressCsvRows();
      const readyDisabled = exportSeverityProgressDisabled();
      state.ready = false;
      const notReadyDisabled = exportSeverityProgressDisabled();
      state.ready = true;
      state.audit.issues = [];
      const emptyDisabled = exportSeverityProgressDisabled();
      return {
        allRows, queueRows, collapsedRows, readyDisabled, notReadyDisabled, emptyDisabled,
        filename: severityProgressCsvFilename('audit/1')
      };
    ''')
    expected_all = [
        ['severity', 'label', 'reviewed', 'total', 'percent'],
        ['critical', '严重', 1, 1, 100],
        ['high', '高危', 0, 1, 0],
        ['medium', '中危', 1, 1, 100],
        ['low', '低危', 0, 1, 0],
        ['info', '提示', 1, 1, 100],
        ['unknown', '未分级', 0, 1, 0],
    ]
    expected_collapsed = [list(row) for row in expected_all]
    expected_collapsed[1] = ['critical', '严重', 0, 0, 0]
    assert result['allRows'] == expected_all
    assert result['queueRows'] == expected_all
    assert result['collapsedRows'] == expected_collapsed
    assert result['filename'] == 'localguard-audit_1-severity-progress.csv'
    assert result['readyDisabled'] is False
    assert result['notReadyDisabled'] is True
    assert result['emptyDisabled'] is True


def test_ui_severity_progress_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: 'all', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:severity', revokeObjectURL: () => {}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'critical', category: 'other',
         review: 'confirmed', locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      const button = makeElement('button');
      downloadSeverityProgressCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == (
        '\ufeffseverity,label,reviewed,total,percent\r\n'
        'critical,严重,1,1,100\r\n'
        'high,高危,0,0,0\r\n'
        'medium,中危,0,0,0\r\n'
        'low,低危,0,0,0\r\n'
        'info,提示,0,0,0\r\n'
        'unknown,未分级,0,0,0\r\n'
    )
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-severity-progress.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_review_status_group_helper():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'unreviewed'), issue('b', 'confirmed'),
        issue('c', 'false_positive'), issue('d', 'unreviewed')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      const groups = groupIssuesBy(visibleIssues(), 'review_status').map((group) => ({
        name: group.name,
        ids: group.items.map((item) => item.id.slice(0, 1)),
        label: issueGroupLabel(group.name, group.items)
      }));
      return {
        mode: issueGroupModeFromValue('review_status'),
        names: issueReviewStatusGroup({review: 'false_positive'}) + '|'
          + issueReviewStatusGroup({review: 'confirmed'}) + '|'
          + issueReviewStatusGroup({review: 'unreviewed'}),
        groups
      };
    ''')
    assert result['mode'] == 'review_status'
    assert result['names'] == '误报|已确认|未复核'
    assert [group['name'] for group in result['groups']] == ['未复核', '已确认', '误报']
    assert [group['ids'] for group in result['groups']] == [['a', 'd'], ['b'], ['c']]
    assert result['groups'][0]['label'] == '未复核 · 2 条 · 高危 2 · 确认 0 · 误报 0 · 已复核 0/2'
    assert result['groups'][1]['label'] == '已确认 · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1'
    assert result['groups'][2]['label'] == '误报 · 1 条 · 高危 1 · 确认 0 · 误报 1 · 已复核 1/1'


def test_ui_review_status_group_render_and_collapse():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'unreviewed'), issue('b', 'confirmed'), issue('c', 'false_positive')]};
      state.severity = 'all';
      state.issueGroupMode = 'review_status';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const list = document.getElementById('issues-list');
      const initial = list.items.map((section) => ({
        label: section.children[0].textContent,
        expanded: section.children[0].getAttribute('aria-expanded'),
        childCount: section.children.length
      }));
      state.issueCollapsedGroups.add('review_status:已确认');
      renderIssues();
      const collapsed = document.getElementById('issues-list').items[1];
      return {
        initial,
        collapsedLabel: collapsed.children[0].textContent,
        collapsedExpanded: collapsed.children[0].getAttribute('aria-expanded'),
        collapsedChildCount: collapsed.children.length
      };
    ''')
    assert result['initial'] == [
        {
            'label': '未复核 · 1 条 · 高危 1 · 确认 0 · 误报 0 · 已复核 0/1',
            'expanded': 'true', 'childCount': 5,
        },
        {
            'label': '已确认 · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1',
            'expanded': 'true', 'childCount': 5,
        },
        {
            'label': '误报 · 1 条 · 高危 1 · 确认 0 · 误报 1 · 已复核 1/1',
            'expanded': 'true', 'childCount': 5,
        },
    ]
    assert result['collapsedLabel'] == '已确认 · 1 条 · 高危 1 · 确认 1 · 误报 0 · 已复核 1/1'
    assert result['collapsedExpanded'] == 'false'
    assert result['collapsedChildCount'] == 3


def test_ui_group_select_all_checkbox_helper():
    result = run_ui('''
      globalThis.document = {
        activeElement: null,
        getElementById: () => ({value: 'all', classList: {toggle() {}, remove() {}, add() {}}}),
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      renderIssues = () => {};
      updateControls = () => {};
      const group = {
        name: 'src/a.py',
        items: [
          {id: 'a', title: 'Finding a', locations: [{path: 'src/a.py', line: '11'}]},
          {id: 'b', title: 'Finding b', locations: [{path: 'src/a.py', line: '12'}]}
        ]
      };
      state.selectedIssues = new Set();
      const none = issueGroupSelectionState(group);
      state.selectedIssues.add('a');
      const some = issueGroupSelectionState(group);
      setIssueGroupSelected(group, true);
      const all = issueGroupSelectionState(group);
      const idsAfterSelect = [...state.selectedIssues].sort();
      setIssueGroupSelected(group, false);
      const idsAfterClear = [...state.selectedIssues].sort();
      return {none, some, all, idsAfterSelect, idsAfterClear};
    ''')
    assert result == {
        'none': {'selected': 0, 'total': 2, 'all': False, 'some': False},
        'some': {'selected': 1, 'total': 2, 'all': False, 'some': True},
        'all': {'selected': 2, 'total': 2, 'all': True, 'some': False},
        'idsAfterSelect': ['a', 'b'],
        'idsAfterClear': [],
    }


def test_ui_group_select_all_checkbox_render_and_collapse():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, path) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review: 'unreviewed', locations: [{path, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'src/a.py'), issue('b', 'src/b.py')]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const checkboxOf = (index) => document.getElementById('issues-list').items[index].children[3].children[0];
      const initial = {
        count: document.getElementById('issues-list').items[0].children.length,
        checked: checkboxOf(0).checked,
        ariaLabel: checkboxOf(0).getAttribute('aria-label')
      };
      checkboxOf(0).checked = true;
      checkboxOf(0).listeners.change();
      const selected = {
        ids: [...state.selectedIssues].sort(),
        checked: checkboxOf(0).checked,
        count: document.getElementById('selected-count').textContent,
        batchConfirmDisabled: document.getElementById('batch-confirm').disabled
      };
      checkboxOf(0).checked = false;
      checkboxOf(0).listeners.change();
      const cleared = {
        ids: [...state.selectedIssues].sort(),
        checked: checkboxOf(0).checked,
        count: document.getElementById('selected-count').textContent
      };
      state.issueCollapsedGroups.add('file:src/a.py');
      renderIssues();
      const collapsed = {
        count: document.getElementById('issues-list').items[0].children.length,
        ids: [...state.selectedIssues].sort()
      };
      return {initial, selected, cleared, collapsed};
    ''')
    assert result == {
        'initial': {
            'count': 5, 'checked': False, 'ariaLabel': '全选本组：src/a.py'
        },
        'selected': {
            'ids': ['a' * 32],
            'checked': True,
            'count': '1',
            'batchConfirmDisabled': False,
        },
        'cleared': {'ids': [], 'checked': False, 'count': '0'},
        'collapsed': {'count': 3, 'ids': []},
    }


def test_ui_review_notes_csv_helper_and_disabled_state():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, review, note) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        rule_id: `lg.rule.${id}`, scanner: 'semgrep', review, review_note: note,
        locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit/1', status: 'completed', issues: [
        issue('a', 'confirmed', '=legacy,note'), issue('b', 'unreviewed', 'plain note')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.reviewNotes = new Map([['a'.repeat(32), '=cmd,note']]);
      state.ready = true;
      const allRows = reviewNotesCsvRows();
      state.unreviewedOnly = true;
      const queueRows = reviewNotesCsvRows();
      const readyDisabled = exportReviewNotesDisabled();
      state.ready = false;
      const notReadyDisabled = exportReviewNotesDisabled();
      state.ready = true;
      state.audit.issues = [];
      const emptyDisabled = exportReviewNotesDisabled();
      return {
        allRows, queueRows, readyDisabled, notReadyDisabled, emptyDisabled,
        filename: reviewNotesCsvFilename('audit/1')
      };
    ''')
    assert result['allRows'] == [
        ['issue_id', 'rule_id', 'path', 'line', 'severity', 'review_status', 'note'],
        ['a' * 32, 'lg.rule.a', 'src/a.py', '11', 'high', 'confirmed', '=cmd,note'],
        ['b' * 32, 'lg.rule.b', 'src/b.py', '11', 'high', 'unreviewed', 'plain note'],
    ]
    assert result['queueRows'] == [
        ['issue_id', 'rule_id', 'path', 'line', 'severity', 'review_status', 'note'],
        ['b' * 32, 'lg.rule.b', 'src/b.py', '11', 'high', 'unreviewed', 'plain note'],
    ]
    assert result['filename'] == 'localguard-audit_1-review-notes.csv'
    assert result['readyDisabled'] is False
    assert result['notReadyDisabled'] is True
    assert result['emptyDisabled'] is True


def test_ui_review_notes_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: 'all', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:notes', revokeObjectURL: () => {}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         rule_id: 'lg.rule.a', scanner: 'semgrep', review: 'confirmed',
         review_note: '=cmd,note', locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.ready = true;
      const button = makeElement('button');
      downloadReviewNotesCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == (
        '\ufeffissue_id,rule_id,path,line,severity,review_status,note\r\n'
        + 'a' * 32 + ',lg.rule.a,src/a.py,11,high,confirmed,"\'=cmd,note"\r\n'
    )
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-review-notes.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_group_collapse_shortcut_helper():
    result = run_ui('''
      const makeEvent = (props) => Object.assign({
        ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, key: '',
        preventDefault() { this.prevented = true; }
      }, props);
      const parsed = {
        left: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'ArrowLeft'})),
        right: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'ArrowRight'})),
        legacyLeft: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'Left'})),
        noShift: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, key: 'ArrowLeft'})),
        withAlt: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, altKey: true, key: 'ArrowLeft'})),
        otherKey: issueGroupShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'a'}))
      };
      const panelButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})};
      const panelInput = {tagName: 'INPUT', isContentEditable: false, closest: () => ({})};
      const outsideButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => null};
      globalThis.document = {activeElement: panelButton, addEventListener() {}};
      const targets = {
        panelButton: issuePanelKeyboardTarget()
      };
      document.activeElement = panelInput;
      targets.panelInput = issuePanelKeyboardTarget();
      document.activeElement = outsideButton;
      targets.outsideButton = issuePanelKeyboardTarget();
      document.activeElement = panelButton;
      state.issueGroupMode = 'file';
      let collapsed = null;
      let renderOptions = null;
      let announced = '';
      setAllIssueGroupsCollapsed = (value) => { collapsed = value; };
      renderIssues = (options) => { renderOptions = options; };
      announce = (message) => { announced = message; };
      const leftEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'ArrowLeft'});
      const handledLeft = handleIssueGroupShortcut(leftEvent);
      const leftResult = {
        handled: handledLeft, collapsed, skipPersist: renderOptions?.skipPersist,
        prevented: leftEvent.prevented, announced
      };
      state.issueGroupMode = 'flat';
      const flatEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'ArrowRight'});
      const flatHandled = handleIssueGroupShortcut(flatEvent);
      return {parsed, targets, leftResult, flatHandled, flatPrevented: Boolean(flatEvent.prevented)};
    ''')
    assert result['parsed'] == {
        'left': 'collapse', 'right': 'expand', 'legacyLeft': 'collapse',
        'noShift': '', 'withAlt': '', 'otherKey': '',
    }
    assert result['targets'] == {
        'panelButton': True, 'panelInput': False, 'outsideButton': False,
    }
    assert result['leftResult'] == {
        'handled': True, 'collapsed': True, 'skipPersist': True,
        'prevented': True, 'announced': '已折叠全部分组。',
    }
    assert result['flatHandled'] is False
    assert result['flatPrevented'] is False


def test_ui_render_issues_skip_persist_option():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: 'all', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll(selector) {
          return selector === '[data-focus-key]'
            ? this.items.filter((item) => item.dataset.focusKey)
            : [];
        },
        contains(node) { return this.items.includes(node); },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        removeAttribute(name) { delete this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: []};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      let groupSaves = 0;
      let filterSaves = 0;
      saveIssueGroupState = () => { groupSaves += 1; };
      saveIssueFilterState = () => { filterSaves += 1; };
      renderIssues({skipPersist: true});
      return {groupSaves, filterSaves};
    ''')
    assert result == {'groupSaves': 0, 'filterSaves': 0}


def test_ui_issue_pagination_helper():
    result = run_ui('''
      const controls = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!controls[id]) controls[id] = {value: 'all'};
          return controls[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed',
        issues: Array.from({length: 60}, (_, index) => ({id: String(index).repeat(32)}))};
      state.reviews = new Map();
      renderIssues = () => {};
      state.issueRenderLimit = 50;
      const initialDisabled = issueLoadMoreDisabled(60);
      loadMoreIssues();
      const afterLoad = state.issueRenderLimit;
      const afterDisabled = issueLoadMoreDisabled(60);
      state.issueRenderLimit = 100;
      const allDisabled = issueLoadMoreDisabled(60);
      return {
        initialDisabled, afterLoad, afterDisabled, allDisabled,
        signature: issuePageSignature([{id: 'a'}, {id: 'b'}])
      };
    ''')
    assert result == {
        'initialDisabled': False, 'afterLoad': 100, 'afterDisabled': True,
        'allDisabled': True, 'signature': 'a|b',
    }


def test_ui_issue_pagination_render_and_scroll():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) {
            this.children.push(...children);
            if (this.id === 'issues-list') this.items.push(...children);
          },
          replaceChildren(...children) {
            this.children = children.slice();
            if (this.id === 'issues-list') this.items = children.slice();
          },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = Array.from({length: 60}, (_, index) => ({
        id: String(index).repeat(32), title: `Finding ${index}`, severity: 'high',
        category: 'other', review: 'unreviewed',
        locations: [{path: `src/f${index}.py`, line: String(index + 1)}]
      }));
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.issueRenderLimit = 100;
      state.issuePageSignature = 'stale';
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const list = document.getElementById('issues-list');
      const loadMore = document.getElementById('load-more-issues');
      const initial = {
        rendered: list.items.length,
        buttonText: loadMore.textContent,
        buttonDisabled: loadMore.disabled,
        filteredCount: document.getElementById('filtered-count').textContent,
        progress: document.getElementById('issue-review-progress-label').textContent
      };
      list.scrollTop = 240;
      loadMoreIssues();
      const after = {
        rendered: document.getElementById('issues-list').items.length,
        buttonText: document.getElementById('load-more-issues').textContent,
        buttonDisabled: document.getElementById('load-more-issues').disabled,
        scrollTop: document.getElementById('issues-list').scrollTop,
        filteredCount: document.getElementById('filtered-count').textContent,
        progress: document.getElementById('issue-review-progress-label').textContent
      };
      return {initial, after};
    ''')
    assert result == {
        'initial': {
            'rendered': 50, 'buttonText': '加载更多', 'buttonDisabled': False,
            'filteredCount': '60', 'progress': '已复核 0 / 总数 60',
        },
        'after': {
            'rendered': 60, 'buttonText': '已全部加载', 'buttonDisabled': True,
            'scrollTop': 240, 'filteredCount': '60', 'progress': '已复核 0 / 总数 60',
        },
    }


def test_ui_issue_sort_helper():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, path, line, severityValue, review, rule) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue, category: 'other',
        rule_id: rule, review, locations: [{path, line}]
      });
      const input = [
        issue('a', 'src/z.py', '20', 'low', 'confirmed', 'r2'),
        issue('b', 'src/a.py', '10', 'critical', 'unreviewed', 'r3'),
        issue('c', 'src/m.py', '5', 'high', 'false_positive', 'r1')
      ];
      const ids = (mode) => sortIssuesByMode(input, mode).map((item) => item.id.slice(0, 1));
      return {
        parsed: [
          issueSortModeFromValue('risk'), issueSortModeFromValue('file'),
          issueSortModeFromValue('severity'), issueSortModeFromValue('review_status'),
          issueSortModeFromValue('rule'), issueSortModeFromValue('invalid')
        ],
        risk: ids('risk'), file: ids('file'), severity: ids('severity'),
        review: ids('review_status'), rule: ids('rule')
      };
    ''')
    assert result == {
        'parsed': ['risk', 'file', 'severity', 'review_status', 'rule', 'risk'],
        'risk': ['a', 'b', 'c'],
        'file': ['b', 'c', 'a'],
        'severity': ['b', 'c', 'a'],
        'review': ['b', 'a', 'c'],
        'rule': ['c', 'a', 'b'],
    }


def test_ui_issue_sort_render_resets_pagination():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: 'all', checked: false,
        disabled: false, hidden: false, indeterminate: false,
        items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll(selector) {
          return selector === '[data-focus-key]'
            ? this.items.filter((item) => item.dataset.focusKey)
            : [];
        },
        contains(node) { return this.items.includes(node); },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        removeAttribute(name) { delete this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = Array.from({length: 60}, (_, index) => ({
        id: String(index).repeat(32), title: `Finding ${index}`, severity: 'high',
        category: 'other', review: 'unreviewed', rule_id: `r${String(59 - index).padStart(2, '0')}`,
        locations: [{path: `src/f${String(59 - index).padStart(2, '0')}.py`, line: '11'}]
      }));
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueSort = 'file';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.issueRenderLimit = 100;
      state.issuePageSignature = 'stale';
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const list = document.getElementById('issues-list');
      return {
        rendered: list.children.length,
        limit: state.issueRenderLimit,
        signature: state.issuePageSignature,
        expectedSignature: issuePageSignature(visibleIssues()),
        firstVisibleId: visibleIssues()[0].id.slice(0, 2),
        sortSelect: document.getElementById('issue-sort').value
      };
    ''')
    assert result['rendered'] == 50
    assert result['limit'] == 50
    assert result['signature'] == result['expectedSignature']
    assert result['firstVisibleId'] == '59'
    assert result['sortSelect'] == 'file'


def test_ui_severity_filter_counts_helper():
    result = run_ui('''
      const elements = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {value: 'all'};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severityValue, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue, category: 'other',
        review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'critical', 'confirmed'), issue('b', 'critical', 'confirmed'),
        issue('c', 'high', 'confirmed'), issue('d', 'low', 'unreviewed'),
        issue('e', 'unknown', 'unreviewed')
      ]};
      state.severity = 'high';
      state.unreviewedOnly = true;
      state.reviews = new Map();
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      return issueSeverityFilterCounts();
    ''')
    assert result == {
        'critical': 1, 'high': 1, 'medium': 0,
        'low': 1, 'info': 0, 'unknown': 1,
    }


def test_ui_severity_filter_counts_render():
    result = run_ui('''
      const elements = {};
      const makeButton = (value) => ({
        dataset: {severity: value}, attrs: {},
        setAttribute(name, value2) { this.attrs[name] = String(value2); },
        getAttribute(name) { return this.attrs[name]; }
      });
      const severityButtons = ['all', 'critical', 'high', 'medium', 'low', 'info', 'unknown'].map(makeButton);
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: 'all', checked: false,
        disabled: false, hidden: false, indeterminate: false,
        items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll(selector) {
          return selector === 'button[data-severity]' ? severityButtons : [];
        },
        contains(node) { return this.items.includes(node); },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        removeAttribute(name) { delete this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'critical', category: 'other',
         review: 'confirmed', locations: [{path: 'src/a.py', line: '11'}]},
        {id: 'b'.repeat(32), title: 'Finding b', severity: 'high', category: 'other',
         review: 'unreviewed', locations: [{path: 'src/b.py', line: '22'}]}
      ];
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'high';
      state.issueSort = 'risk';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = true;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      return {
        critical: document.getElementById('severity-count-critical').textContent,
        high: document.getElementById('severity-count-high').textContent,
        unknown: document.getElementById('severity-count-unknown').textContent,
        allPressed: severityButtons[0].getAttribute('aria-pressed'),
        highPressed: severityButtons[2].getAttribute('aria-pressed')
      };
    ''')
    assert result == {
        'critical': '1', 'high': '1', 'unknown': '0',
        'allPressed': 'false', 'highPressed': 'true',
    }


def test_ui_issue_group_severity_distribution_helper():
    result = run_ui('''
      return {
        distribution: issueGroupSeverityDistribution([
          {severity: 'unknown'}, {severity: 'low'}, {severity: 'critical'},
          {severity: 'low'}, {severity: 'high'}, {severity: 'critical'},
          {severity: 'low'}, {bogus: true}
        ]),
        empty: issueGroupSeverityDistribution([])
      };
    ''')
    assert result == {
        'distribution': '严重 2 · 高危 1 · 低危 3 · 未分级 2',
        'empty': '',
    }


def test_ui_issue_group_severity_distribution_render_when_collapsed():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const levels = ['critical', 'critical', 'high', 'low', 'low', 'low', 'unknown'];
      const sampleIssues = levels.map((severityValue, index) => ({
        id: String(index).repeat(32), title: `Finding ${index}`, severity: severityValue,
        category: 'other', review: 'unreviewed',
        locations: [{path: 'src/a.py', line: String(index + 1)}]
      }));
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const section = document.getElementById('issues-list').children[0];
      return {
        label: section.children[0].textContent,
        childCount: section.children.length
      };
    ''')
    assert result == {
        'label': 'src/a.py · 7 条 · 严重 2 · 高危 1 · 低危 3 · 未分级 1 · 确认 0 · 误报 0 · 已复核 0/7',
        'childCount': 3,
    }


def test_ui_batch_selection_bar_markup():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    assert '<div id="batch-selection-bar" class="batch-selection-bar" role="status" aria-live="polite" hidden>' in html
    assert 'id="batch-confirm-selected"' in html
    assert 'id="batch-false-positive-selected"' in html
    assert 'id="clear-issue-selection"' in html


def test_ui_batch_selection_bar_helper():
    result = run_ui('''
      const elements = {};
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {id, value: '', hidden: true, textContent: '', disabled: false};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.visibleIssueIds = ['a', 'b'];
      state.selectedIssues = new Set(['a', 'stale']);
      state.ready = true;
      state.batchReviewing = false;
      renderBatchSelectionBar();
      const visible = {
        hidden: document.getElementById('batch-selection-bar').hidden,
        count: document.getElementById('batch-selection-count').textContent,
        confirmDisabled: document.getElementById('batch-confirm-selected').disabled,
        falseDisabled: document.getElementById('batch-false-positive-selected').disabled,
        clearDisabled: document.getElementById('clear-issue-selection').disabled
      };
      let decision = '';
      let rendered = 0;
      let announcement = '';
      showBatchConfirm = (value) => { decision = value; };
      renderIssues = () => { rendered += 1; };
      announce = (message) => { announcement = message; };
      batchSelectedReview('false_positive');
      clearIssueSelection();
      return {
        visible, decision, rendered, announcement,
        selected: [...state.selectedIssues]
      };
    ''')
    assert result == {
        'visible': {
            'hidden': False, 'count': '已选 1 项', 'confirmDisabled': False,
            'falseDisabled': False, 'clearDisabled': False,
        },
        'decision': 'false_positive', 'rendered': 1,
        'announcement': '已取消选择。', 'selected': [],
    }


def test_ui_batch_selection_bar_render_and_clear():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]},
        {id: 'b'.repeat(32), title: 'Finding b', severity: 'low', category: 'other',
         review: 'unreviewed', locations: [{path: 'src/b.py', line: '22'}]}
      ];
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set([sampleIssues[0].id, sampleIssues[1].id]);
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const bar = document.getElementById('batch-selection-bar');
      const initial = {
        hidden: bar.hidden,
        count: document.getElementById('batch-selection-count').textContent,
        confirmDisabled: document.getElementById('batch-confirm-selected').disabled
      };
      clearIssueSelection();
      const cleared = {
        hidden: document.getElementById('batch-selection-bar').hidden,
        count: document.getElementById('batch-selection-count').textContent,
        selected: [...state.selectedIssues]
      };
      return {initial, cleared};
    ''')
    assert result == {
        'initial': {'hidden': False, 'count': '已选 2 项', 'confirmDisabled': False},
        'cleared': {'hidden': True, 'count': '已选 0 项', 'selected': []},
    }


def test_ui_pagination_nav_helper():
    result = run_ui('''
      state.issueRenderLimit = 50;
      const first = issuePaginationState(120);
      state.issueRenderLimit = 100;
      const second = issuePaginationState(120);
      state.issueRenderLimit = 150;
      const last = issuePaginationState(120);
      const single = issuePaginationState(50);
      renderIssues = () => {};
      state.issueRenderLimit = 50;
      const next = goToIssuePage('next', 120);
      const afterNext = state.issueRenderLimit;
      const prev = goToIssuePage('prev', 120);
      const afterPrev = state.issueRenderLimit;
      const invalid = goToIssuePage('sideways', 120);
      return {first, second, last, single, next, afterNext, prev, afterPrev, invalid};
    ''')
    assert result == {
        'first': {
            'total': 120, 'totalPages': 3, 'currentPage': 1, 'hasPagination': True,
            'prevDisabled': True, 'nextDisabled': False,
        },
        'second': {
            'total': 120, 'totalPages': 3, 'currentPage': 2, 'hasPagination': True,
            'prevDisabled': False, 'nextDisabled': False,
        },
        'last': {
            'total': 120, 'totalPages': 3, 'currentPage': 3, 'hasPagination': True,
            'prevDisabled': False, 'nextDisabled': True,
        },
        'single': {
            'total': 50, 'totalPages': 1, 'currentPage': 1, 'hasPagination': False,
            'prevDisabled': True, 'nextDisabled': True,
        },
        'next': True, 'afterNext': 100, 'prev': True, 'afterPrev': 50, 'invalid': False,
    }


def test_ui_pagination_nav_render_and_scroll():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = Array.from({length: 120}, (_, index) => ({
        id: String(index).repeat(32), title: `Finding ${index}`, severity: 'high',
        category: 'other', review: 'unreviewed',
        locations: [{path: `src/f${index}.py`, line: '11'}]
      }));
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const snapshot = () => ({
        hidden: document.getElementById('issue-pagination-nav').hidden,
        label: document.getElementById('issue-page-label').textContent,
        prevDisabled: document.getElementById('issue-page-prev').disabled,
        nextDisabled: document.getElementById('issue-page-next').disabled,
        rendered: document.getElementById('issues-list').children.length,
        scrollTop: document.getElementById('issues-list').scrollTop
      });
      const first = snapshot();
      document.getElementById('issues-list').scrollTop = 320;
      goToIssuePage('next');
      const second = snapshot();
      goToIssuePage('next');
      const third = snapshot();
      return {first, second, third};
    ''')
    assert result == {
        'first': {
            'hidden': False, 'label': '第 1 / 3 页 · 每页 50 条',
            'prevDisabled': True, 'nextDisabled': False,
            'rendered': 50, 'scrollTop': 0,
        },
        'second': {
            'hidden': False, 'label': '第 2 / 3 页 · 每页 50 条',
            'prevDisabled': False, 'nextDisabled': False,
            'rendered': 100, 'scrollTop': 320,
        },
        'third': {
            'hidden': False, 'label': '第 3 / 3 页 · 每页 50 条',
            'prevDisabled': False, 'nextDisabled': True,
            'rendered': 120, 'scrollTop': 320,
        },
    }


def test_ui_issue_position_label_helpers():
    result = run_ui('''
      const flat = issuePositionLabels([{id: 'a'}, {id: 'b'}, {id: 'c'}]);
      const groups = issueGroupPositionLabels([
        {name: 'x', items: [{id: 'a'}, {id: 'b'}]},
        {name: 'y', items: [{id: 'c'}]}
      ]);
      return {flat: [...flat], groups: [...groups]};
    ''')
    assert result == {
        'flat': [['a', '#1 of 3'], ['b', '#2 of 3'], ['c', '#3 of 3']],
        'groups': [['a', '#1 of 2'], ['b', '#2 of 2'], ['c', '#1 of 1']],
    }


def test_ui_issue_position_label_render_grouped_flat_and_paged():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, path) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review: 'unreviewed', locations: [{path, line: '11'}]
      });
      const labelOf = (card) => card.children[0].children.find((child) => String(child.className).includes('issue-position'))?.textContent;
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a', 'src/a.py'), issue('b', 'src/a.py'), issue('c', 'src/b.py')]};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const sections = document.getElementById('issues-list').children;
      const grouped = {
        groupCount: sections.length,
        cards: sections.map((section) => section.children.slice(4).map(labelOf)),
        collapsedChildCount: sections[1]?.children.length
      };
      state.issueGroupMode = 'flat';
      renderIssues();
      const flat = document.getElementById('issues-list').children.map(labelOf);
      const sampleIssues = Array.from({length: 60}, (_, index) => issue(String(index).padStart(2, '0'), `src/f${String(index).padStart(2, '0')}.py`));
      state.audit.issues = sampleIssues;
      state.issueSort = 'file';
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      renderIssues();
      loadMoreIssues();
      const cards = document.getElementById('issues-list').children;
      const paged = {first: labelOf(cards[0]), fiftyFirst: labelOf(cards[50]), last: labelOf(cards[59])};
      return {grouped, flat, paged};
    ''')
    assert result == {
        'grouped': {
            'groupCount': 2,
            'cards': [['#1 of 2', '#2 of 2'], []],
            'collapsedChildCount': 3,
        },
        'flat': ['#1 of 3', '#2 of 3', '#3 of 3'],
        'paged': {'first': '#1 of 60', 'fiftyFirst': '#51 of 60', 'last': '#60 of 60'},
    }


def test_ui_rule_search_helpers():
    result = run_ui('''
      const options = findingsFilterOptions([
        {id: 'a'.repeat(32), rule_id: 'lg.rule.a', rule_name: '弱加密', scanner: 'semgrep'},
        {id: 'b'.repeat(32), rule_id: 'lg.rule.b', rule_title: 'Hardcoded credential', scanner: 'gitleaks'},
        {id: 'c'.repeat(32), rule_id: 'lg.rule.c', scanner: 'semgrep'}
      ]);
      state.ruleFilterLabels = new Map(Object.entries(options.rule_labels));
      const values = {
        labelA: ruleFilterLabelFor('lg.rule.a'),
        labelC: ruleFilterLabelFor('lg.rule.c'),
        fromLabel: ruleFilterValueFromInput('lg.rule.a · 弱加密'),
        fromId: ruleFilterValueFromInput('lg.rule.b'),
        empty: ruleFilterValueFromInput(''),
        raw: ruleFilterValueFromInput('custom.rule')
      };
      const list = {
        options: [
          {value: 'lg.rule.a · 弱加密', hidden: false},
          {value: 'lg.rule.b · Hardcoded credential', hidden: false}
        ]
      };
      globalThis.document = {getElementById: (id) => id === 'rule-filter-options' ? list : null};
      renderRuleFilterOptions('credential');
      const credential = list.options.map((option) => option.hidden);
      renderRuleFilterOptions('');
      const emptyQuery = list.options.map((option) => option.hidden);
      return {options, values, credential, emptyQuery};
    ''')
    assert result['options'] == {
        'rule_ids': ['lg.rule.a', 'lg.rule.b', 'lg.rule.c'],
        'rule_labels': {'lg.rule.a': '弱加密', 'lg.rule.b': 'Hardcoded credential'},
        'scanners': ['gitleaks', 'N/A', 'semgrep'],
        'scanner_labels': {},
    }
    assert result['values'] == {
        'labelA': 'lg.rule.a · 弱加密', 'labelC': 'lg.rule.c',
        'fromLabel': 'lg.rule.a', 'fromId': 'lg.rule.b',
        'empty': 'all', 'raw': 'custom.rule',
    }
    assert result['credential'] == [True, False]
    assert result['emptyQuery'] == [False, False]


def test_ui_rule_search_datalist_render_and_filter_state():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id === 'rule-filter' ? 'INPUT' : '');
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const ruleInput = document.getElementById('rule-filter');
      ruleInput.setAttribute('list', 'rule-filter-options');
      const all = [
        {id: 'a'.repeat(32), rule_id: 'lg.rule.a', rule_name: '弱加密', scanner: 'semgrep'},
        {id: 'b'.repeat(32), rule_id: 'lg.rule.b', rule_name: 'Hardcoded credential', scanner: 'gitleaks'}
      ];
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: all};
      state.severity = 'all';
      state.ready = true;
      populateFindingFilters(all);
      const list = document.getElementById('rule-filter-options');
      const initial = {
        inputValue: ruleInput.value,
        options: list.children.map((option) => option.value)
      };
      ruleInput.value = 'lg.rule.b · Hardcoded credential';
      const selectedRule = issueFilters().rule_id;
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
      ruleInput.value = '';
      const cleared = issueFilters().rule_id;
      return {initial, selectedRule, savedRule: saved.rule_id, savedKeys: Object.keys(saved).sort(), cleared};
    ''')
    assert result == {
        'initial': {
            'inputValue': '',
            'options': ['lg.rule.a · 弱加密', 'lg.rule.b · Hardcoded credential'],
        },
        'selectedRule': 'lg.rule.b',
        'savedRule': 'lg.rule.b',
        'savedKeys': ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search', 'severity', 'sort', 'triage', 'unreviewedOnly'],
        'cleared': 'all',
    }


def test_ui_issue_quick_review_helper():
    result = run_ui('''
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.ready = true;
      state.batchReviewing = false;
      state.reviewPending = new Set();
      state.reviews = new Map();
      const issue = {id: 'a'.repeat(32), review: 'unreviewed'};
      const initial = {
        confirmed: issueQuickReviewDisabled(issue, 'confirmed'),
        falsePositive: issueQuickReviewDisabled(issue, 'false_positive')
      };
      state.reviews.set(issue.id, 'confirmed');
      const alreadyConfirmed = {
        confirmed: issueQuickReviewDisabled(issue, 'confirmed'),
        falsePositive: issueQuickReviewDisabled(issue, 'false_positive')
      };
      state.reviews.clear();
      state.batchReviewing = true;
      const batching = issueQuickReviewDisabled(issue, 'confirmed');
      state.batchReviewing = false;
      state.audit.status = 'running';
      const active = issueQuickReviewDisabled(issue, 'confirmed');
      state.audit.status = 'completed';
      state.reviewPending.add(issue.id);
      const pending = issueQuickReviewDisabled(issue, 'confirmed');
      return {initial, alreadyConfirmed, batching, active, pending};
    ''')
    assert result == {
        'initial': {'confirmed': False, 'falsePositive': False},
        'alreadyConfirmed': {'confirmed': True, 'falsePositive': False},
        'batching': True, 'active': True, 'pending': True,
    }


def test_ui_issue_quick_review_render_and_click():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, indeterminate: false,
          items: [], children: [], attrs: {}, dataset: {}, listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll(selector) {
            return selector === '[data-focus-key]'
              ? this.items.filter((item) => item.dataset.focusKey)
              : [];
          },
          contains(node) { return this.items.includes(node); },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          removeAttribute(name) { delete this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'a'.repeat(32);
      const issue = {id, title: 'Finding a', severity: 'high', category: 'other',
        review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]};
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: [issue]};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const card = document.getElementById('issues-list').children[0];
      const quick = card.children[0].children.find((child) => String(child.className).includes('issue-quick-review'));
      const buttons = quick.children;
      const byDecision = (decision) => buttons.find((button) => button.dataset.decision === decision);
      const initial = {
        labels: buttons.map((button) => button.textContent),
        confirmDisabled: byDecision('confirmed').disabled,
        falseDisabled: byDecision('false_positive').disabled,
        confirmAria: byDecision('confirmed').getAttribute('aria-label')
      };
      const calls = [];
      reviewIssue = (issueId, decision) => { calls.push([issueId, decision]); };
      byDecision('confirmed').listeners.click();
      byDecision('false_positive').listeners.click();
      state.reviews.set(id, 'confirmed');
      renderIssues();
      const updatedCard = document.getElementById('issues-list').children[0];
      const updatedQuick = updatedCard.children[0].children.find((child) => String(child.className).includes('issue-quick-review'));
      const updated = updatedQuick.children.map((button) => button.disabled);
      return {initial, calls, updated};
    ''')
    assert result == {
        'initial': {
            'labels': ['确认', '误报'],
            'confirmDisabled': False,
            'falseDisabled': False,
            'confirmAria': '确认：Finding a',
        },
        'calls': [[ 'a' * 32, 'confirmed'], ['a' * 32, 'false_positive']],
        'updated': [True, False],
    }


def test_ui_scanner_search_helpers():
    result = run_ui('''
      const options = findingsFilterOptions([
        {id: 'a'.repeat(32), rule_id: 'lg.rule.a', scanner: 'semgrep', engine: 'semgrep-cli'},
        {id: 'b'.repeat(32), rule_id: 'lg.rule.b', scanner: 'gitleaks', engine: 'gitleaks'}
      ]);
      state.scannerFilterLabels = new Map(Object.entries(options.scanner_labels));
      const values = {
        label: scannerFilterLabelFor('semgrep'),
        plain: scannerFilterLabelFor('gitleaks'),
        fromLabel: scannerFilterValueFromInput('semgrep · semgrep-cli'),
        fromId: scannerFilterValueFromInput('gitleaks'),
        empty: scannerFilterValueFromInput(''),
        raw: scannerFilterValueFromInput('custom.scanner')
      };
      const list = {
        options: [
          {value: 'semgrep · semgrep-cli', hidden: false},
          {value: 'gitleaks', hidden: false}
        ]
      };
      globalThis.document = {getElementById: (id) => id === 'scanner-filter-options' ? list : null};
      renderScannerFilterOptions('gitleaks');
      const gitleaks = list.options.map((option) => option.hidden);
      renderScannerFilterOptions('');
      const emptyQuery = list.options.map((option) => option.hidden);
      return {options, values, gitleaks, emptyQuery};
    ''')
    assert result['options'] == {
        'rule_ids': ['lg.rule.a', 'lg.rule.b'],
        'rule_labels': {},
        'scanners': ['gitleaks', 'semgrep', 'semgrep-cli'],
        'scanner_labels': {'semgrep': 'semgrep-cli'},
    }
    assert result['values'] == {
        'label': 'semgrep · semgrep-cli', 'plain': 'gitleaks',
        'fromLabel': 'semgrep', 'fromId': 'gitleaks',
        'empty': 'all', 'raw': 'custom.scanner',
    }
    assert result['gitleaks'] == [True, False]
    assert result['emptyQuery'] == [False, False]


def test_ui_scanner_search_datalist_render_and_filter_state():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id === 'scanner-filter' ? 'INPUT' : '');
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const scannerInput = document.getElementById('scanner-filter');
      scannerInput.setAttribute('list', 'scanner-filter-options');
      const all = [
        {id: 'a'.repeat(32), rule_id: 'lg.rule.a', scanner: 'semgrep', engine: 'semgrep-cli'},
        {id: 'b'.repeat(32), rule_id: 'lg.rule.b', scanner: 'gitleaks', engine: 'gitleaks'}
      ];
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: all};
      state.severity = 'all';
      state.ready = true;
      populateFindingFilters(all);
      const list = document.getElementById('scanner-filter-options');
      const initial = {
        inputValue: scannerInput.value,
        options: list.children.map((option) => option.value)
      };
      scannerInput.value = 'semgrep · semgrep-cli';
      const selectedScanner = issueFilters().scanner;
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
      scannerInput.value = '';
      const cleared = issueFilters().scanner;
      return {
        initial, selectedScanner, savedScanner: saved.scanner,
        savedKeys: Object.keys(saved).sort(), cleared
      };
    ''')
    assert result == {
        'initial': {
            'inputValue': '',
            'options': ['gitleaks', 'semgrep · semgrep-cli', 'semgrep-cli'],
        },
        'selectedScanner': 'semgrep',
        'savedScanner': 'semgrep',
        'savedKeys': ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search', 'severity', 'sort', 'triage', 'unreviewedOnly'],
        'cleared': 'all',
    }


def test_ui_triage_search_helpers():
    result = run_ui('''
      const values = {
        likelyTrue: triageFilterLabelFor('likely_true'),
        falsePositive: triageFilterLabelFor('likely_false'),
        fromLabel: triageFilterValueFromInput('likely_false · 可能误报'),
        fromId: triageFilterValueFromInput('uncertain'),
        empty: triageFilterValueFromInput(''),
        raw: triageFilterValueFromInput('custom.triage')
      };
      const list = {
        options: [
          {value: 'likely_true · 可能是真的', hidden: false},
          {value: 'likely_false · 可能误报', hidden: false},
          {value: 'uncertain · 不确定', hidden: false}
        ]
      };
      globalThis.document = {getElementById: (id) => id === 'triage-filter-options' ? list : null};
      renderTriageFilterOptions('误报');
      const falsePositive = list.options.map((option) => option.hidden);
      renderTriageFilterOptions('');
      const emptyQuery = list.options.map((option) => option.hidden);
      return {values, falsePositive, emptyQuery};
    ''')
    assert result == {
        'values': {
            'likelyTrue': 'likely_true · 可能是真的',
            'falsePositive': 'likely_false · 可能误报',
            'fromLabel': 'likely_false', 'fromId': 'uncertain',
            'empty': 'all', 'raw': 'custom.triage',
        },
        'falsePositive': [True, False, True],
        'emptyQuery': [False, False, False],
    }


def test_ui_triage_search_datalist_render_and_filter_state():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id === 'triage-filter' ? 'INPUT' : '');
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const triageInput = document.getElementById('triage-filter');
      triageInput.setAttribute('list', 'triage-filter-options');
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.severity = 'all';
      state.ready = true;
      populateFindingFilters([]);
      const list = document.getElementById('triage-filter-options');
      const initial = {
        inputValue: triageInput.value,
        options: list.children.map((option) => option.value)
      };
      triageInput.value = 'likely_false · 可能误报';
      const selectedTriage = issueFilters().triage;
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
      triageInput.value = '';
      const cleared = issueFilters().triage;
      return {
        initial, selectedTriage, savedTriage: saved.triage,
        savedKeys: Object.keys(saved).sort(), cleared
      };
    ''')
    assert result == {
        'initial': {
            'inputValue': '',
            'options': [
                'likely_true · 可能是真的', 'likely_false · 可能误报',
                'uncertain · 不确定', 'abstained · 模型未判定', 'none · 未分诊'
            ],
        },
        'selectedTriage': 'likely_false',
        'savedTriage': 'likely_false',
        'savedKeys': ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search', 'severity', 'sort', 'triage', 'unreviewedOnly'],
        'cleared': 'all',
    }


def test_ui_review_search_helpers():
    result = run_ui('''
      const values = {
        unreviewed: reviewFilterLabelFor('unreviewed'),
        confirmed: reviewFilterLabelFor('confirmed'),
        falsePositive: reviewFilterLabelFor('false_positive'),
        fromLabel: reviewFilterValueFromInput('false_positive · 误报'),
        fromId: reviewFilterValueFromInput('confirmed'),
        empty: reviewFilterValueFromInput(''),
        raw: reviewFilterValueFromInput('custom.review')
      };
      const list = {
        options: [
          {value: 'unreviewed · 待复核', hidden: false},
          {value: 'confirmed · 已确认', hidden: false},
          {value: 'false_positive · 误报', hidden: false}
        ]
      };
      globalThis.document = {getElementById: (id) => id === 'review-filter-options' ? list : null};
      renderReviewFilterOptions('误报');
      const falsePositive = list.options.map((option) => option.hidden);
      renderReviewFilterOptions('');
      const emptyQuery = list.options.map((option) => option.hidden);
      return {values, falsePositive, emptyQuery};
    ''')
    assert result == {
        'values': {
            'unreviewed': 'unreviewed · 待复核',
            'confirmed': 'confirmed · 已确认',
            'falsePositive': 'false_positive · 误报',
            'fromLabel': 'false_positive', 'fromId': 'confirmed',
            'empty': 'all', 'raw': 'custom.review',
        },
        'falsePositive': [True, True, False],
        'emptyQuery': [False, False, False],
    }


def test_ui_review_search_datalist_render_and_filter_state():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id === 'review-filter' ? 'INPUT' : '');
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const reviewInput = document.getElementById('review-filter');
      reviewInput.setAttribute('list', 'review-filter-options');
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.severity = 'all';
      state.ready = true;
      populateFindingFilters([]);
      const list = document.getElementById('review-filter-options');
      const initial = {
        inputValue: reviewInput.value,
        options: list.children.map((option) => option.value)
      };
      reviewInput.value = 'false_positive · 误报';
      const selectedReview = issueFilters().review;
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
      reviewInput.value = '';
      const cleared = issueFilters().review;
      return {
        initial, selectedReview, savedReview: saved.review,
        savedKeys: Object.keys(saved).sort(), cleared
      };
    ''')
    assert result == {
        'initial': {
            'inputValue': '',
            'options': ['unreviewed · 待复核', 'confirmed · 已确认', 'false_positive · 误报'],
        },
        'selectedReview': 'false_positive',
        'savedReview': 'false_positive',
        'savedKeys': ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search', 'severity', 'sort', 'triage', 'unreviewedOnly'],
        'cleared': 'all',
    }


def test_ui_issue_title_search_helpers():
    result = run_ui('''
      const sampleIssues = [
        {id: 'a'.repeat(32), title: 'Alpha token', rule_id: 'lg.rule.a',
         severity: 'high', category: 'other', locations: [{path: 'src/a.py', line: '11'}]},
        {id: 'b'.repeat(32), title: 'Beta finding', rule_id: 'lg.rule.b',
         severity: 'high', category: 'other', locations: [{path: 'src/b.py', line: '22'}]}
      ];
      const ids = (filters) => filteredFindings(sampleIssues, {
        severity: 'all', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all', ...filters
      }).map((issue) => issue.id.slice(0, 1));
      const encoded = encodeIssueSearch('src/a.py', 'lg.rule.a');
      return {
        encoded,
        decoded: decodeIssueSearch(encoded),
        legacy: decodeIssueSearch('src/a.py'),
        both: ids({search: 'src/a.py', title_search: 'lg.rule.a'}),
        titleOnly: ids({title_search: 'lg.rule.a'}),
        pathOnly: ids({search: 'src/a.py'}),
        empty: ids({search: '', title_search: ''})
      };
    ''')
    assert result == {
        'encoded': '{"path":"src/a.py","title":"lg.rule.a"}',
        'decoded': {'path': 'src/a.py', 'title': 'lg.rule.a'},
        'legacy': {'path': 'src/a.py', 'title': ''},
        'both': ['a'], 'titleOnly': ['a'], 'pathOnly': ['a'], 'empty': ['a', 'b'],
    }


def test_ui_issue_title_search_render_and_persist():
    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {
        'issue-search': {id: 'issue-search', value: 'src/a.py'},
        'issue-title-search': {id: 'issue-title-search', value: 'lg.rule.a'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {id, value: 'all', options: []};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      state.ready = true;
      saveIssueFilterState();
      const saved = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));
      elements['issue-search'].value = '';
      elements['issue-title-search'].value = '';
      restoreIssueFilterState(saved);
      return {
        savedSearch: saved.search,
        savedKeys: Object.keys(saved).sort(),
        pathValue: elements['issue-search'].value,
        titleValue: elements['issue-title-search'].value
      };
    ''')
    assert result == {
        'savedSearch': '{"path":"src/a.py","title":"lg.rule.a"}',
        'savedKeys': ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search', 'severity', 'sort', 'triage', 'unreviewedOnly'],
        'pathValue': 'src/a.py',
        'titleValue': 'lg.rule.a',
    }


def test_ui_severity_filter_button_pressed_helper():
    result = run_ui('''
      const buttons = ['all', 'high', 'low'].map((severity) => ({
        dataset: {severity}, attrs: {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      }));
      const controls = {
        'severity-filters': {querySelectorAll: () => buttons},
        'issue-search': {value: ''}, 'issue-title-search': {value: ''},
        'review-filter': {value: 'all'}, 'triage-filter': {value: 'all'},
        'rule-filter': {value: 'all'}, 'scanner-filter': {value: 'all'},
        'issue-sort': {value: 'risk'}, 'unreviewed-only': {checked: false}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => controls[id] || null,
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const pressed = () => buttons.map((button) => button.getAttribute('aria-pressed'));
      state.severity = 'high';
      renderSeverityFilterButtons();
      const high = pressed();
      restoreIssueFilterState({
        severity: 'low', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all',
        search: '', mode: 'flat', sort: 'risk', unreviewedOnly: false
      });
      const restored = {severity: state.severity, pressed: pressed()};
      restoreIssueFilterState(null);
      const cleared = {severity: state.severity, pressed: pressed()};
      return {high, restored, cleared};
    ''')
    assert result == {
        'high': ['false', 'true', 'false'],
        'restored': {'severity': 'low', 'pressed': ['false', 'false', 'true']},
        'cleared': {'severity': 'all', 'pressed': ['true', 'false', 'false']},
    }


def test_ui_severity_filter_button_pressed_render_and_clear():
    result = run_ui('''
      const elements = {};
      const buttons = ['all', 'high', 'low'].map((severity) => ({
        dataset: {severity}, attrs: {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      }));
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: (selector) => selector === 'button[data-severity]' ? buttons : [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (id === 'severity-filters') {
            if (!elements[id]) elements[id] = {id, querySelectorAll: () => buttons};
            return elements[id];
          }
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.severity = 'high';
      state.ready = true;
      schedulePills = () => {};
      renderIssues = () => {};
      const counts = {issueSeverityFilterCounts: issueSeverityFilterCounts()};
      renderSeverityFilterCounts();
      const pressed = () => buttons.map((button) => button.getAttribute('aria-pressed'));
      const rendered = pressed();
      clearIssueFilters();
      const cleared = {severity: state.severity, pressed: pressed()};
      return {rendered, cleared};
    ''')
    assert result == {
        'rendered': ['false', 'true', 'false'],
        'cleared': {'severity': 'all', 'pressed': ['true', 'false', 'false']},
    }


def test_ui_collapse_all_buttons_persist_group_state():
    result = run_ui('''
      const controls = {
        'issue-search': {value: ''}, 'review-filter': {value: 'all'},
        'triage-filter': {value: 'all'}, 'rule-filter': {value: 'all'},
        'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!controls[id]) controls[id] = {value: 'all'};
          return controls[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.reviews = new Map();
      let saves = 0;
      let renders = 0;
      saveIssueGroupState = () => { saves += 1; };
      renderIssues = () => { renders += 1; };
      setAllIssueGroupsCollapsedAndSave(true);
      const collapsed = {saves, renders, keys: [...state.issueCollapsedGroups]};
      setAllIssueGroupsCollapsedAndSave(false);
      const expanded = {saves, renders, keys: [...state.issueCollapsedGroups]};
      return {collapsed, expanded};
    ''')
    assert result == {
        'collapsed': {'saves': 1, 'renders': 1, 'keys': ['file:src/a.py']},
        'expanded': {'saves': 2, 'renders': 2, 'keys': []},
    }


def test_ui_collapse_shortcut_does_not_persist_group_state():
    result = run_ui('''
      globalThis.document = {
        activeElement: {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})},
        getElementById: (id) => ({id, value: 'all'}),
        addEventListener() {}
      };
      state.issueGroupMode = 'file';
      let saves = 0;
      let renderOptions = null;
      saveIssueGroupState = () => { saves += 1; };
      renderIssues = (options) => { renderOptions = options; };
      announce = () => {};
      const event = {
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false,
        key: 'ArrowLeft', preventDefault() {}
      };
      const handled = handleIssueGroupShortcut(event);
      return {handled, saves, skipPersist: renderOptions?.skipPersist};
    ''')
    assert result == {'handled': True, 'saves': 0, 'skipPersist': True}


def test_ui_collapsed_group_badge_helper():
    result = run_ui('''
      const groups = [{name: 'a'}, {name: 'b'}, {name: 'c'}];
      state.issueCollapsedGroups = new Set(['file:a', 'file:b']);
      const partial = issueCollapsedGroupBadgeState(groups, 'file');
      state.issueCollapsedGroups = new Set(['file:a', 'file:b', 'file:c']);
      const all = issueCollapsedGroupBadgeState(groups, 'file');
      state.issueCollapsedGroups = new Set();
      const none = issueCollapsedGroupBadgeState(groups, 'file');
      const flat = issueCollapsedGroupBadgeState(groups, 'flat');
      const empty = issueCollapsedGroupBadgeState([], 'file');
      return {partial, all, none, flat, empty};
    ''')
    assert result == {
        'partial': {
            'total': 3, 'collapsed': 2, 'hidden': False,
            'label': '折叠 2/3 组', 'action': 'collapse'
        },
        'all': {
            'total': 3, 'collapsed': 3, 'hidden': False,
            'label': '折叠 3/3 组', 'action': 'expand'
        },
        'none': {
            'total': 3, 'collapsed': 0, 'hidden': False,
            'label': '折叠 0/3 组', 'action': 'collapse'
        },
        'flat': {
            'total': 3, 'collapsed': 0, 'hidden': True,
            'label': '折叠 0/3 组', 'action': 'collapse'
        },
        'empty': {
            'total': 0, 'collapsed': 0, 'hidden': True,
            'label': '折叠 0/0 组', 'action': 'collapse'
        },
    }


def test_ui_collapsed_group_badge_render_and_toggle():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const el = {
          tag, id: '', className: '', textContent: '', value: 'all', checked: false,
          disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
          listeners: {}, scrollTop: 0, options: [],
          classList: {toggle() {}, remove() {}, add() {}},
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children.slice(); },
          querySelectorAll: (selector) => selector === 'button[data-severity]' ? [] : [],
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; },
          focus() { globalThis.document.activeElement = this; },
          addEventListener(type, handler) { this.listeners[type] = handler; }
        };
        return el;
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const sampleIssues = Array.from({length: 60}, (_, index) => ({
        id: String(index).repeat(32), title: `Finding ${index}`, severity: 'high',
        category: 'other', review: 'unreviewed',
        locations: [{path: `src/${index < 30 ? 'a' : 'b'}.py`, line: '11'}]
      }));
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src', issues: sampleIssues};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      document.getElementById('issue-search').value = '';
      document.getElementById('issue-title-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      const badge = document.getElementById('issue-collapsed-badge');
      const snapshot = () => ({
        hidden: badge.hidden, label: badge.textContent,
        action: badge.dataset.action, ariaLabel: badge.getAttribute('aria-label')
      });
      const initial = snapshot();
      setAllIssueGroupsCollapsed(true);
      renderIssues();
      const allCollapsed = snapshot();
      setAllIssueGroupsCollapsed(false);
      renderIssues();
      const noneCollapsed = snapshot();
      state.issueGroupMode = 'flat';
      renderIssues();
      const flat = snapshot();
      return {initial, allCollapsed, noneCollapsed, flat};
    ''')
    assert result == {
        'initial': {
            'hidden': False, 'label': '折叠 1/2 组',
            'action': 'collapse', 'ariaLabel': '折叠全部组'
        },
        'allCollapsed': {
            'hidden': False, 'label': '折叠 2/2 组',
            'action': 'expand', 'ariaLabel': '展开全部组'
        },
        'noneCollapsed': {
            'hidden': False, 'label': '折叠 0/2 组',
            'action': 'collapse', 'ariaLabel': '折叠全部组'
        },
        'flat': {
            'hidden': True, 'label': '折叠 0/0 组',
            'action': 'collapse', 'ariaLabel': '折叠全部组'
        },
    }


def test_ui_severity_distribution_csv_helper():
    result = run_ui('''
      const controls = {
        'issue-search': {value: ''}, 'issue-title-search': {value: ''},
        'review-filter': {value: 'all'}, 'triage-filter': {value: 'all'},
        'rule-filter': {value: 'all'}, 'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!controls[id]) controls[id] = {value: 'all'};
          return controls[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, severityValue, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: severityValue,
        category: 'other', review, locations: [{path: `src/${id}.py`, line: '11'}]
      });
      state.audit = {audit_id: 'audit/1', status: 'completed', issues: [
        issue('a', 'critical', 'confirmed'), issue('b', 'critical', 'unreviewed'),
        issue('c', 'high', 'unreviewed'), issue('d', 'medium', 'false_positive'),
        issue('e', 'unknown', 'unreviewed')
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.ready = true;
      const allRows = severityDistributionCsvRows();
      state.unreviewedOnly = true;
      const queueRows = severityDistributionCsvRows();
      return {
        allRows, queueRows, filename: severityDistributionCsvFilename('audit/1'),
        disabled: exportSeverityProgressDisabled()
      };
    ''')
    assert result['allRows'] == [
        ['severity', 'label', 'count', 'reviewed', 'unreviewed', 'percent'],
        ['critical', '严重', 2, 1, 1, 50],
        ['high', '高危', 1, 0, 1, 0],
        ['medium', '中危', 1, 1, 0, 100],
        ['low', '低危', 0, 0, 0, 0],
        ['info', '提示', 0, 0, 0, 0],
        ['unknown', '未分级', 1, 0, 1, 0],
    ]
    assert result['queueRows'] == [
        ['severity', 'label', 'count', 'reviewed', 'unreviewed', 'percent'],
        ['critical', '严重', 1, 0, 1, 0],
        ['high', '高危', 1, 0, 1, 0],
        ['medium', '中危', 0, 0, 0, 0],
        ['low', '低危', 0, 0, 0, 0],
        ['info', '提示', 0, 0, 0, 0],
        ['unknown', '未分级', 1, 0, 1, 0],
    ]
    assert result['filename'] == 'localguard-audit_1-severity-distribution.csv'
    assert result['disabled'] is False


def test_ui_severity_distribution_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:distribution', revokeObjectURL: () => {}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('issue-title-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         review: 'confirmed', locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.reviews = new Map();
      state.ready = true;
      const button = makeElement('button');
      downloadSeverityDistributionCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == (
        '\ufeffseverity,label,count,reviewed,unreviewed,percent\r\n'
        'critical,严重,0,0,0,0\r\n'
        'high,高危,1,1,0,100\r\n'
        'medium,中危,0,0,0,0\r\n'
        'low,低危,0,0,0,0\r\n'
        'info,提示,0,0,0,0\r\n'
        'unknown,未分级,0,0,0,0\r\n'
    )
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-severity-distribution.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_group_collapse_state_csv_helper():
    result = run_ui('''
      const controls = {
        'issue-search': {value: ''}, 'issue-title-search': {value: ''},
        'review-filter': {value: 'all'}, 'triage-filter': {value: 'all'},
        'rule-filter': {value: 'all'}, 'scanner-filter': {value: 'all'}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!controls[id]) controls[id] = {value: 'all'};
          return controls[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const issue = (id, path, review) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review, locations: [{path, line: '11'}]
      });
      state.audit = {audit_id: 'audit/1', status: 'completed', issues: [
        issue('a', 'src/a.py', 'confirmed'), issue('b', 'src/a.py', 'unreviewed'),
        issue('c', 'src/b.py', 'false_positive')
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.ready = true;
      state.reviews = new Map();
      const rows = groupCollapseStateCsvRows();
      const flatRows = groupCollapseStateCsvRows('flat');
      state.issueGroupMode = 'flat';
      const flatDisabled = exportGroupCollapseStateDisabled();
      state.issueGroupMode = 'file';
      const fileDisabled = exportGroupCollapseStateDisabled();
      return {
        rows, flatRows, flatDisabled, fileDisabled,
        filename: groupCollapseStateCsvFilename('audit/1')
      };
    ''')
    assert result['rows'] == [
        ['group_name', 'group_mode', 'count', 'reviewed', 'unreviewed', 'collapsed', 'percent'],
        ['src/a.py', 'file', 2, 1, 1, False, 50],
        ['src/b.py', 'file', 1, 1, 0, True, 100],
    ]
    assert result['flatRows'] == []
    assert result['flatDisabled'] is True
    assert result['fileDisabled'] is False
    assert result['filename'] == 'localguard-audit_1-group-collapse-state.csv'


def test_ui_group_collapse_state_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:collapse', revokeObjectURL: () => {}};
      announce = () => {};
      document.getElementById('issue-search').value = '';
      document.getElementById('issue-title-search').value = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        {id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other',
         review: 'confirmed', locations: [{path: 'src/a.py', line: '11'}]}
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      state.reviews = new Map();
      state.ready = true;
      const button = makeElement('button');
      downloadGroupCollapseStateCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == (
        '\ufeffgroup_name,group_mode,count,reviewed,unreviewed,collapsed,percent\r\n'
        'src/a.py,file,1,1,0,true,100\r\n'
    )
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-group-collapse-state.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_group_summary_text_persistence_helper():
    result = run_ui('''
      const elements = {
        'issue-group-summary': {id: 'issue-group-summary', textContent: '', hidden: false},
        'issue-search': {value: ''}, 'issue-title-search': {value: ''},
        'review-filter': {value: 'all'}, 'triage-filter': {value: 'all'},
        'rule-filter': {value: 'all'}, 'scanner-filter': {value: 'all'},
        'issue-sort': {value: 'risk'}, 'unreviewed-only': {checked: false}
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {id, value: 'all', textContent: '', hidden: false};
          return elements[id];
        },
        createElement: () => ({value: '', dataset: {}, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}}),
        querySelectorAll: () => []
      };
      const summary = () => ({
        state: state.groupSummaryText,
        text: elements['issue-group-summary'].textContent,
        hidden: elements['issue-group-summary'].hidden
      });
      setIssueGroupSummaryText('分组 2 · 可见 5');
      const set = summary();
      restoreIssueFilterState({
        severity: 'all', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all',
        search: '', groupSummary: '恢复的摘要', mode: 'file', sort: 'risk', unreviewedOnly: false
      });
      const restored = summary();
      restoreIssueFilterState(null);
      const clearedRestore = summary();
      schedulePills = () => {};
      announce = () => {};
      let saves = 0;
      renderIssues = () => { elements['issue-group-summary'].textContent = '重新计算的摘要'; };
      saveIssueFilterState = () => { saves += 1; };
      setIssueGroupSummaryText('旧摘要');
      clearIssueFilters();
      const cleared = { ...summary(), saves };
      return {set, restored, clearedRestore, cleared};
    ''')
    assert result == {
        'set': {'state': '分组 2 · 可见 5', 'text': '分组 2 · 可见 5', 'hidden': False},
        'restored': {'state': '恢复的摘要', 'text': '恢复的摘要', 'hidden': False},
        'clearedRestore': {'state': '', 'text': '', 'hidden': True},
        'cleared': {'state': '', 'text': '', 'hidden': True, 'saves': 1},
    }


def test_ui_group_summary_text_render_persists():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: 'all', checked: false,
        disabled: false, hidden: false, items: [], children: [], attrs: {}, dataset: {},
        listeners: {}, scrollTop: 0, options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children.slice(); },
        querySelectorAll: (selector) => selector === 'button[data-severity]' ? [] : [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        focus() { globalThis.document.activeElement = this; },
        addEventListener(type, handler) { this.listeners[type] = handler; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({
        id: id.repeat(32), title: `Finding ${id}`, severity: 'high', category: 'other',
        review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]
      });
      state.audit = {audit_id: 'audit-1', status: 'completed', truncated: false, root: 'C:/src',
        issues: [issue('a'), issue('b')]};
      state.severity = 'all';
      state.issueSort = 'risk';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.ready = true;
      state.batchReviewing = false;
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.changedFiles = new Set();
      state.exportingFilteredCsv = false;
      state.includeCollapsedGroupsInCsv = false;
      state.unreviewedOnly = false;
      state.groupSummaryText = '';
      document.getElementById('issue-search').value = '';
      document.getElementById('issue-title-search').value = '';
      document.getElementById('review-filter').value = 'all';
      document.getElementById('triage-filter').value = 'all';
      document.getElementById('rule-filter').value = 'all';
      document.getElementById('scanner-filter').value = 'all';
      renderIssues();
      return {
        state: state.groupSummaryText,
        text: document.getElementById('issue-group-summary').textContent,
        hidden: document.getElementById('issue-group-summary').hidden
      };
    ''')
    assert result == {
        'state': '分组 1 · 可见 2 · 已复核 0 · 未复核 2 · 确认 0 · 误报 0 · 高危 2',
        'text': '分组 1 · 可见 2 · 已复核 0 · 未复核 2 · 确认 0 · 误报 0 · 高危 2',
        'hidden': False,
    }


def test_ui_group_summary_text_csv_helper():
    result = run_ui('''
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.groupSummaryText = '分组 2 · 可见 5';
      const rows = groupSummaryTextCsvRows();
      const csv = groupSummaryTextCsv();
      state.groupSummaryText = '   ';
      const blankDisabled = exportGroupSummaryTextDisabled();
      state.groupSummaryText = '摘要';
      const readyDisabled = exportGroupSummaryTextDisabled();
      return {
        rows, csv, blankDisabled, readyDisabled,
        filename: groupSummaryTextCsvFilename('audit/1')
      };
    ''')
    assert result == {
        'rows': [['summary'], ['分组 2 · 可见 5']],
        'csv': '\ufeffsummary\r\n分组 2 · 可见 5\r\n',
        'blankDisabled': True,
        'readyDisabled': False,
        'filename': 'localguard-audit_1-group-summary.csv',
    }


def test_ui_group_summary_text_csv_download_and_focus_restore():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const blobs = [];
      globalThis.Blob = function Blob(parts, options) {
        blobs.push({content: parts[0], type: options.type});
      };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.ready = true;
      state.groupSummaryText = '=cmd,1';
      const button = makeElement('button');
      downloadGroupSummaryTextCsv(button);
      return {
        content: blobs[0]?.content,
        type: blobs[0]?.type,
        download: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focused: button.focused,
        activeElement: document.activeElement === button
      };
    })();
    ''')
    assert result['content'] == '\ufeffsummary\r\n"\'=cmd,1"\r\n'
    assert result['type'] == 'text/csv;charset=utf-8'
    assert result['download'] == 'localguard-audit-1-group-summary.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['focused'] is True
    assert result['activeElement'] is True


def test_ui_group_summary_shortcut_helper():
    result = run_ui('''
      const makeEvent = (props) => Object.assign({
        ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, key: '',
        preventDefault() { this.prevented = true; }
      }, props);
      const parsed = {
        lower: groupSummaryShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 's'})),
        upper: groupSummaryShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'S'})),
        noShift: groupSummaryShortcutFromEvent(makeEvent({ctrlKey: true, key: 's'})),
        withAlt: groupSummaryShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, altKey: true, key: 's'})),
        otherKey: groupSummaryShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'a'}))
      };
      const panelButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})};
      const panelInput = {tagName: 'INPUT', isContentEditable: false, closest: () => ({})};
      const outsideButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => null};
      const exportButton = {id: 'export-group-summary-text', focused: false, focus() { this.focused = true; }};
      state.groupSummaryText = '分组摘要';
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      let downloads = 0;
      let lastButton = null;
      downloadGroupSummaryTextCsv = (button) => { downloads += 1; lastButton = button; };
      globalThis.document = {
        activeElement: panelButton, addEventListener() {},
        getElementById: (id) => id === 'export-group-summary-text' ? exportButton : null
      };
      const event = makeEvent({ctrlKey: true, shiftKey: true, key: 's'});
      const handled = handleIssueGroupSummaryShortcut(event);
      const success = {
        handled, downloads, prevented: event.prevented,
        buttonPassed: lastButton === exportButton
      };
      globalThis.document.getElementById = () => null;
      const missingEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 's'});
      const missingHandled = handleIssueGroupSummaryShortcut(missingEvent);
      const missing = {handled: missingHandled, downloads, buttonPassed: Boolean(lastButton)};
      state.groupSummaryText = '';
      const emptyEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 's'});
      const empty = {
        handled: handleIssueGroupSummaryShortcut(emptyEvent), downloads,
        prevented: Boolean(emptyEvent.prevented)
      };
      state.groupSummaryText = '分组摘要';
      document.activeElement = panelInput;
      const inputEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 's'});
      const input = {
        handled: handleIssueGroupSummaryShortcut(inputEvent), downloads,
        prevented: Boolean(inputEvent.prevented)
      };
      document.activeElement = outsideButton;
      const outsideEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 's'});
      const outside = handleIssueGroupSummaryShortcut(outsideEvent);
      return {parsed, success, missing, empty, input, outside};
    ''')
    assert result == {
        'parsed': {
            'lower': True, 'upper': True, 'noShift': False,
            'withAlt': False, 'otherKey': False,
        },
        'success': {'handled': True, 'downloads': 1, 'prevented': True, 'buttonPassed': True},
        'missing': {'handled': True, 'downloads': 2, 'buttonPassed': False},
        'empty': {'handled': False, 'downloads': 2, 'prevented': False},
        'input': {'handled': False, 'downloads': 2, 'prevented': False},
        'outside': False,
    }


def test_ui_group_summary_text_csv_export_guard():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; globalThis.document.activeElement = this; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      state.groupSummaryText = '分组摘要';
      state.ready = true;
      state.audit = {audit_id: '', status: 'completed', issues: []};
      const noAuditDisabled = exportGroupSummaryTextDisabled();
      downloadGroupSummaryTextCsv(makeElement('button'));
      const afterNoAudit = blobs;
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      const activeDisabled = exportGroupSummaryTextDisabled();
      downloadGroupSummaryTextCsv(makeElement('button'));
      const afterActive = blobs;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.ready = false;
      const notReadyDisabled = exportGroupSummaryTextDisabled();
      downloadGroupSummaryTextCsv(makeElement('button'));
      const afterNotReady = blobs;
      state.ready = true;
      const readyDisabled = exportGroupSummaryTextDisabled();
      return {
        noAuditDisabled, afterNoAudit, activeDisabled, afterActive,
        notReadyDisabled, afterNotReady, readyDisabled
      };
    })();
    ''')
    assert result == {
        'noAuditDisabled': True, 'afterNoAudit': 0,
        'activeDisabled': True, 'afterActive': 0,
        'notReadyDisabled': True, 'afterNotReady': 0,
        'readyDisabled': False,
    }


def test_ui_group_summary_text_button_sync_in_update_controls():
    result = run_ui('''
      const elements = {};
      const makeElement = (id = '') => ({
        id, textContent: '', value: 'all', checked: false, disabled: false, hidden: false,
        dataset: {}, attrs: {}, options: [], classList: {toggle() {}, remove() {}, add() {}},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        addEventListener() {}
      });
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = makeElement(id);
          return elements[id];
        },
        querySelectorAll: () => []
      };
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.groupSummaryText = '分组摘要';
      state.issueGroupMode = 'flat';
      state.visibleIssueIds = [];
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      const button = () => elements['export-group-summary-text'].disabled;
      updateControls();
      const enabled = button();
      state.groupSummaryText = '';
      updateControls();
      const blank = button();
      state.groupSummaryText = '分组摘要';
      state.audit.status = 'running';
      updateControls();
      const active = button();
      state.audit.status = 'completed';
      state.audit.audit_id = '';
      updateControls();
      const noAudit = button();
      state.audit.audit_id = 'audit-1';
      state.ready = false;
      updateControls();
      const notReady = button();
      return {enabled, blank, active, noAudit, notReady};
    ''')
    assert result == {
        'enabled': False, 'blank': True, 'active': True,
        'noAudit': True, 'notReady': True,
    }


def test_ui_severity_badges_refresh_after_poll_audit():
    result = run_ui('''return (async () => {
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      tool = async () => ({
        audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [{id: 'a'.repeat(32), title: 'Finding a', severity: 'high', category: 'other', review: 'unreviewed'}]
      });
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      const renders = [];
      renderSeverityFilterCounts = () => { renders.push(state.audit.issues.length); };
      updateIssueGroupBulkButtons = () => {};
      await pollAudit(0);
      return {renders, count: state.audit.issues.length, seq: state.severityCountsSeq};
    })();
    ''')
    assert result == {'renders': [1], 'count': 1, 'seq': 1}


def test_ui_severity_badges_poll_audit_ignores_stale_response():
    result = run_ui('''return (async () => {
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      const issue = (id, severity) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity, category: 'other', review: 'unreviewed'});
      let resolveOld;
      const oldPromise = new Promise((resolve) => { resolveOld = resolve; });
      let calls = 0;
      tool = async () => {
        calls += 1;
        if (calls === 1) return oldPromise;
        return {audit_id: 'audit-1', status: 'completed', progress: 100,
          issues: [issue('a', 'high')]};
      };
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      const renders = [];
      renderSeverityFilterCounts = () => { renders.push(state.audit.issues.length); };
      updateIssueGroupBulkButtons = () => {};
      const oldPoll = pollAudit(0);
      const newPoll = pollAudit(0);
      await newPoll;
      resolveOld({audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('b', 'low')]});
      await oldPoll;
      return {renders, count: state.audit.issues.length, seq: state.severityCountsSeq};
    })();
    ''')
    assert result == {'renders': [1], 'count': 1, 'seq': 2}


def test_ui_group_summary_text_csv_filename_fallback_and_no_audit_guard():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, dataset: {}, attrs: {},
        href: '', download: '', clicked: false, removed: false, focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        click() { this.clicked = true; },
        remove() { this.removed = true; },
        focus() { this.focused = true; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      state.audit = {audit_id: '', status: 'completed', issues: []};
      state.ready = true;
      state.groupSummaryText = '分组摘要';
      const filename = groupSummaryTextCsvFilename();
      const explicitUndefined = groupSummaryTextCsvFilename(undefined);
      const disabled = exportGroupSummaryTextDisabled();
      downloadGroupSummaryTextCsv(makeElement('button'));
      return {filename, explicitUndefined, disabled, blobs};
    })();
    ''')
    assert result == {
        'filename': 'localguard-audit-group-summary.csv',
        'explicitUndefined': 'localguard-audit-group-summary.csv',
        'disabled': True,
        'blobs': 0,
    }


def test_ui_group_summary_text_csv_filename_sanitizes_audit_id():
    result = run_ui('''
      return {
        filename: groupSummaryTextCsvFilename('audit/1'),
        token: safeCsvToken('audit/1', 'audit')
      };
    ''')
    assert result == {
        'filename': 'localguard-audit_1-group-summary.csv',
        'token': 'audit_1',
    }


def test_ui_group_summary_text_csv_filename_call_is_explicit():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')
    assert 'groupSummaryTextCsvFilename(state.audit?.audit_id)' in app_js


def test_ui_group_badge_refresh_after_poll_audit():
    result = run_ui('''return (async () => {
      globalThis.document = {getElementById: (id) => ({value: id.includes('search') ? '' : 'all'})};
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.severity = 'all';
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      const issue = (id, path) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        category: 'other', review: 'unreviewed', locations: [{path, line: '11'}]});
      tool = async () => ({audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('a', 'src/a.py'), issue('b', 'src/a.py')]});
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      const bulkUpdates = [];
      updateIssueGroupBulkButtons = (groups) => { bulkUpdates.push(groups.map((group) => group.name)); };
      await pollAudit(0);
      return {bulkUpdates, count: state.audit.issues.length, seq: state.severityCountsSeq};
    })();
    ''')
    assert result == {'bulkUpdates': [['src/a.py']], 'count': 2, 'seq': 1}


def test_ui_group_badge_poll_audit_ignores_stale_response():
    result = run_ui('''return (async () => {
      globalThis.document = {getElementById: (id) => ({value: id.includes('search') ? '' : 'all'})};
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.severity = 'all';
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      const issue = (id, path) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        category: 'other', review: 'unreviewed', locations: [{path, line: '11'}]});
      let resolveOld;
      const oldPromise = new Promise((resolve) => { resolveOld = resolve; });
      let calls = 0;
      tool = async () => {
        calls += 1;
        if (calls === 1) return oldPromise;
        return {audit_id: 'audit-1', status: 'completed', progress: 100,
          issues: [issue('a', 'src/a.py')]};
      };
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      const bulkUpdates = [];
      updateIssueGroupBulkButtons = (groups) => { bulkUpdates.push(groups.map((group) => group.name)); };
      const oldPoll = pollAudit(0);
      const newPoll = pollAudit(0);
      await newPoll;
      resolveOld({audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('b', 'src/b.py')]});
      await oldPoll;
      return {bulkUpdates, count: state.audit.issues.length, seq: state.severityCountsSeq};
    })();
    ''')
    assert result == {'bulkUpdates': [['src/a.py']], 'count': 1, 'seq': 2}


def test_ui_group_badge_hidden_after_poll_audit_in_flat_mode():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (id = '') => ({
        id, textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {},
        setAttribute(name, value) { this.attrs[name] = String(value); }
      });
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        }
      };
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.severity = 'all';
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      tool = async () => ({
        audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [{id: 'a'.repeat(32), title: 'Finding a', severity: 'high',
          category: 'other', review: 'unreviewed', locations: [{path: 'src/a.py', line: '11'}]}]
      });
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      await pollAudit(0);
      return {
        hidden: elements['issue-collapsed-badge'].hidden,
        text: elements['issue-collapsed-badge'].textContent,
        collapseDisabled: elements['issue-collapse-all'].disabled,
        expandDisabled: elements['issue-expand-all'].disabled
      };
    })();
    ''')
    assert result == {
        'hidden': True,
        'text': '折叠 0/0 组',
        'collapseDisabled': True,
        'expandDisabled': True,
    }


def test_ui_group_summary_text_cleared_and_guarded_after_audit_switch():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '',
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      renderSeverityFilterButtons = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      announce = () => {};
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: []};
      setIssueGroupSummaryText('旧审计摘要');
      adoptAudit({audit_id: 'audit-2', status: 'completed', issues: []});
      const afterSwitch = {
        summary: state.groupSummaryText,
        filename: groupSummaryTextCsvFilename(state.audit?.audit_id),
        disabled: exportGroupSummaryTextDisabled()
      };
      state.ready = true;
      setIssueGroupSummaryText('新审计摘要');
      const withSummary = {
        summary: state.groupSummaryText,
        filename: groupSummaryTextCsvFilename(state.audit?.audit_id),
        disabled: exportGroupSummaryTextDisabled()
      };
      adoptAudit({audit_id: '', status: 'completed', issues: []});
      const afterEmptySwitch = {
        summary: state.groupSummaryText,
        filename: groupSummaryTextCsvFilename(state.audit?.audit_id),
        disabled: exportGroupSummaryTextDisabled()
      };
      downloadGroupSummaryTextCsv();
      return {afterSwitch, withSummary, afterEmptySwitch, blobs};
    ''')
    assert result == {
        'afterSwitch': {
            'summary': '', 'filename': 'localguard-audit-2-group-summary.csv', 'disabled': True,
        },
        'withSummary': {
            'summary': '新审计摘要', 'filename': 'localguard-audit-2-group-summary.csv', 'disabled': False,
        },
        'afterEmptySwitch': {
            'summary': '', 'filename': 'localguard-audit-group-summary.csv', 'disabled': True,
        },
        'blobs': 0,
    }


def test_ui_group_summary_text_button_state_after_audit_switch():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        querySelectorAll: () => [],
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = (auditId) => auditId === 'audit-with-summary' ? {
        severity: 'all', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all',
        sort: 'risk', search: '', unreviewedOnly: false, mode: 'file',
        groupSummary: '已保存摘要'
      } : null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      renderSeverityFilterButtons = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      announce = () => {};
      state.ready = true;
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: []};
      state.visibleIssueIds = [];
      const snapshots = [];
      const snapshot = (stage) => {
        updateControls();
        snapshots.push({
          stage,
          summary: state.groupSummaryText,
          disabled: elements['export-group-summary-text'].disabled
        });
      };
      setIssueGroupSummaryText('旧审计摘要');
      adoptAudit({audit_id: 'audit-empty', status: 'completed', issues: []});
      snapshot('empty-before-render');
      renderIssues = () => { applyPendingFilterState(); snapshot('empty-after-render'); };
      renderIssues();
      adoptAudit({audit_id: 'audit-with-summary', status: 'completed', issues: []});
      snapshot('saved-before-render');
      renderIssues = () => { applyPendingFilterState(); snapshot('saved-after-render'); };
      renderIssues();
      return snapshots;
    ''')
    assert result == [
        {'stage': 'empty-before-render', 'summary': '', 'disabled': True},
        {'stage': 'empty-after-render', 'summary': '', 'disabled': True},
        {'stage': 'saved-before-render', 'summary': '已保存摘要', 'disabled': False},
        {'stage': 'saved-after-render', 'summary': '已保存摘要', 'disabled': False},
    ]


def test_ui_group_summary_shortcut_respects_disabled_export():
    result = run_ui('''
      const panelButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})};
      const exportButton = {id: 'export-group-summary-text'};
      globalThis.document = {
        activeElement: panelButton, addEventListener() {},
        getElementById: (id) => id === 'export-group-summary-text' ? exportButton : null
      };
      const makeEvent = () => ({
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 's',
        prevented: false, preventDefault() { this.prevented = true; }
      });
      let downloads = 0;
      downloadGroupSummaryTextCsv = () => { downloads += 1; };
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.groupSummaryText = '';
      const emptyEvent = makeEvent();
      const empty = {
        disabled: exportGroupSummaryTextDisabled(),
        handled: handleIssueGroupSummaryShortcut(emptyEvent),
        prevented: emptyEvent.prevented,
        downloads
      };
      state.groupSummaryText = '分组摘要';
      state.audit.status = 'running';
      const activeEvent = makeEvent();
      const active = {
        disabled: exportGroupSummaryTextDisabled(),
        handled: handleIssueGroupSummaryShortcut(activeEvent),
        prevented: activeEvent.prevented,
        downloads
      };
      return {empty, active};
    ''')
    assert result == {
        'empty': {'disabled': True, 'handled': False, 'prevented': False, 'downloads': 0},
        'active': {'disabled': True, 'handled': False, 'prevented': False, 'downloads': 0},
    }


def test_ui_severity_badge_counts_ignore_unreviewed_only_toggle():
    result = run_ui('''
      globalThis.document = {
        getElementById: (id) => ({value: id.includes('search') ? '' : 'all'})
      };
      const issue = (id, severity, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity, review, category: 'other'});
      state.audit = {
        audit_id: 'audit-1', status: 'completed',
        issues: [
          issue('a', 'high', 'unreviewed'),
          issue('b', 'high', 'confirmed'),
          issue('c', 'medium', 'false_positive'),
          issue('d', 'low', 'unreviewed')
        ]
      };
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      const before = issueSeverityFilterCounts();
      state.unreviewedOnly = true;
      const after = issueSeverityFilterCounts();
      const visible = visibleIssues().length;
      return {before, after, visible};
    ''')
    expected = {
        'critical': 0, 'high': 2, 'medium': 1, 'low': 1, 'info': 0, 'unknown': 0,
    }
    assert result == {'before': expected, 'after': expected, 'visible': 2}


def test_ui_render_issues_severity_badges_are_synchronous():
    source = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')
    start = source.index('  function renderIssues(options = {}) {')
    call = source.index('    renderSeverityFilterCounts();', start)
    segment = source[start:call]
    assert 'await ' not in segment
    assert 'async ' not in segment.split('\n', 1)[0]
    assert run_ui('return renderIssues.constructor.name;') == 'Function'


def test_ui_severity_filter_pressed_state_restored_after_audit_switch():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      const buttons = ['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((severity) => ({
        ...makeElement('button'), dataset: {severity}
      }));
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            if (id === 'severity-filters') {
              elements[id].querySelectorAll = () => buttons;
            }
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = (auditId) => auditId === 'audit-with-high' ? {
        severity: 'high', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all',
        sort: 'risk', search: '', unreviewedOnly: false, mode: 'flat', groupSummary: ''
      } : null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      announce = () => {};
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: []};
      state.severity = 'low';
      adoptAudit({audit_id: 'audit-with-high', status: 'completed', issues: []});
      return {
        severity: state.severity,
        pressed: Object.fromEntries(buttons.map((button) => [button.dataset.severity,
          button.getAttribute('aria-pressed')]))
      };
    ''')
    assert result == {
        'severity': 'high',
        'pressed': {
            'critical': 'false', 'high': 'true', 'medium': 'false', 'low': 'false',
            'info': 'false', 'unknown': 'false',
        },
    }


def test_ui_severity_badges_refresh_after_audit_adoption():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderStats = () => {};
      renderCoverage = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      updateControls = () => {};
      announce = () => {};
      const issue = (id, severity) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity, review: 'unreviewed', category: 'other'});
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: [issue('a', 'low')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const renderSnapshots = [];
      renderIssues = () => {
        renderSeverityFilterCounts();
        renderSnapshots.push(issueSeverityFilterCounts());
      };
      adoptAudit({
        audit_id: 'audit-new', status: 'completed',
        issues: [issue('b', 'high'), issue('c', 'high'), issue('d', 'medium')]
      });
      return {
        renderSnapshots,
        badges: ['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((level) =>
          elements[`severity-count-${level}`].textContent)
      };
    ''')
    expected = {
        'critical': 0, 'high': 2, 'medium': 1, 'low': 0, 'info': 0, 'unknown': 0,
    }
    assert result == {
        'renderSnapshots': [expected],
        'badges': ['0', '2', '1', '0', '0', '0'],
    }


def test_ui_group_summary_text_csv_exports_latest_recomputed_text():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, focus() {},
        click() {}, setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let csvParts = [];
      globalThis.Blob = function Blob(parts) { csvParts = parts; };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      const issue = (id, path, severity) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity, review: 'unreviewed', category: 'other', locations: [{path, line: '11'}]});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'src/a.py', 'high'), issue('b', 'src/a.py', 'medium')
      ]};
      state.reviews = new Map([[`${'b'.repeat(32)}`, 'confirmed']]);
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.groupSummaryText = '旧摘要';
      updateIssueGroupSummary();
      const latest = state.groupSummaryText;
      downloadGroupSummaryTextCsv();
      return {
        latest,
        csv: csvParts[0],
        rows: groupSummaryTextCsvRows(),
        containsOld: csvParts[0].includes('旧摘要')
      };
    ''')
    assert result['latest'].startswith('分组 1')
    assert result['latest'] != '旧摘要'
    assert result['rows'] == [['summary'], [result['latest']]]
    assert result['csv'] == '\ufeffsummary\r\n' + result['latest'] + '\r\n'
    assert result['containsOld'] is False


def test_ui_group_summary_text_csv_escapes_formula_injection():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, focus() {}, click() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const injection = "=cmd|'/c calc'!A1";
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [{
        id: 'a'.repeat(32), title: injection, severity: 'high',
        review: 'unreviewed', category: 'other',
        locations: [{path: injection, line: '11'}]
      }]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.groupSummaryText = '';
      updateIssueGroupSummary();
      const summary = state.groupSummaryText;
      state.groupSummaryText = injection;
      const csv = groupSummaryTextCsv();
      return {summary, csv, rows: groupSummaryTextCsvRows()};
    ''')
    assert result['summary'].startswith('分组 1')
    assert '=cmd' not in result['summary']
    assert result['rows'] == [['summary'], ["=cmd|'/c calc'!A1"]]
    assert result['csv'] == "\ufeffsummary\r\n'=cmd|'/c calc'!A1\r\n"


def test_ui_group_summary_text_export_leaves_state_and_button_unchanged():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        focused: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {},
        click() {}, focus() { this.focused = true; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => 'blob:summary', revokeObjectURL: () => {}};
      announce = () => {};
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      const button = document.getElementById('export-group-summary-text');
      setIssueGroupSummaryText('分组摘要');
      const snapshot = () => ({
        summary: state.groupSummaryText,
        auditId: state.audit.audit_id,
        disabled: exportGroupSummaryTextDisabled(),
        buttonDisabled: button.disabled,
        summaryText: elements['issue-group-summary'].textContent,
        summaryHidden: elements['issue-group-summary'].hidden
      });
      const before = snapshot();
      downloadGroupSummaryTextCsv(button);
      const after = snapshot();
      return {before, after, blobs, focused: button.focused};
    ''')
    expected = {
        'summary': '分组摘要', 'auditId': 'audit-1', 'disabled': False,
        'buttonDisabled': False, 'summaryText': '分组摘要', 'summaryHidden': False,
    }
    assert result == {'before': expected, 'after': expected, 'blobs': 1, 'focused': True}


def test_ui_collapsed_badge_reflects_groups_after_audit_adoption():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, focus() {}, click() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => ({
        severity: 'all', review: 'all', triage: 'all', rule_id: 'all', scanner: 'all',
        sort: 'risk', search: '', unreviewedOnly: false, mode: 'file', groupSummary: ''
      });
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderStats = () => {};
      renderCoverage = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      updateControls = () => {};
      announce = () => {};
      const issue = (id, path) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review: 'unreviewed', category: 'other',
        locations: [{path, line: '11'}]});
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: [issue('a', 'old/a.py')]};
      state.severity = 'all';
      state.issueCollapsedGroups = new Set();
      const groupSnapshots = [];
      renderIssues = () => {
        const groups = groupIssuesBy(visibleIssues(), issueGroupMode());
        groupSnapshots.push(groups.map((group) => group.name));
        updateIssueGroupBulkButtons(groups);
      };
      adoptAudit({
        audit_id: 'audit-new', status: 'completed',
        issues: [issue('a', 'new/a.py'), issue('b', 'new/a.py'), issue('c', 'new/b.py')]
      });
      const badge = elements['issue-collapsed-badge'];
      return {
        groupSnapshots,
        badge: {
          hidden: badge.hidden, text: badge.textContent, action: badge.dataset.action,
          collapseDisabled: elements['issue-collapse-all'].disabled,
          expandDisabled: elements['issue-expand-all'].disabled
        }
      };
    ''')
    assert result == {
        'groupSnapshots': [['new/a.py', 'new/b.py']],
        'badge': {
            'hidden': False, 'text': '折叠 0/2 组', 'action': 'collapse',
            'collapseDisabled': False, 'expandDisabled': False,
        },
    }


def test_ui_severity_badges_refresh_after_audit_adoption_with_critical_counts():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderStats = () => {};
      renderCoverage = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      updateControls = () => {};
      announce = () => {};
      const issue = (id, severity) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity, review: 'unreviewed', category: 'other'});
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-old', status: 'completed', issues: [issue('a', 'low')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const renderSnapshots = [];
      renderIssues = () => {
        renderSeverityFilterCounts();
        renderSnapshots.push(issueSeverityFilterCounts());
      };
      adoptAudit({
        audit_id: 'audit-new', status: 'completed',
        issues: [issue('b', 'critical'), issue('c', 'critical'), issue('d', 'medium')]
      });
      return {
        renderSnapshots,
        badges: ['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((level) =>
          elements[`severity-count-${level}`].textContent)
      };
    ''')
    expected = {
        'critical': 2, 'high': 0, 'medium': 1, 'low': 0, 'info': 0, 'unknown': 0,
    }
    assert result == {
        'renderSnapshots': [expected],
        'badges': ['2', '0', '1', '0', '0', '0'],
    }


def test_ui_review_queue_progress_helper_and_render():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.reviews = new Map([
        [`${'a'.repeat(32)}`, 'confirmed'], [`${'b'.repeat(32)}`, 'false_positive']
      ]);
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      const before = issueQueueProgress();
      renderIssueQueueProgress();
      const initialRender = {
        label: elements['issue-queue-progress-label'].textContent,
        value: elements['issue-queue-progress'].value,
        percent: elements['issue-queue-progress-percent'].textContent,
        attrs: {...elements['issue-queue-progress'].attrs}
      };
      state.unreviewedOnly = true;
      const afterToggle = issueQueueProgress();
      renderIssueQueueProgress();
      const toggledRender = {
        label: elements['issue-queue-progress-label'].textContent,
        value: elements['issue-queue-progress'].value,
        percent: elements['issue-queue-progress-percent'].textContent,
        attrs: {...elements['issue-queue-progress'].attrs}
      };
      state.unreviewedOnly = false;
      renderIssueQueueProgress();
      const restoredRender = {
        label: elements['issue-queue-progress-label'].textContent,
        value: elements['issue-queue-progress'].value,
        percent: elements['issue-queue-progress-percent'].textContent,
        attrs: {...elements['issue-queue-progress'].attrs}
      };
      return {before, afterToggle, initialRender, toggledRender, restoredRender};
    ''')
    expected = {
        'unreviewed': 2, 'total': 4, 'reviewed': 2,
        'confirmed': 1, 'falsePositive': 1, 'percent': 50,
    }
    expected_render = {
        'label': '待复核 2 / 总数 4，已确认 1，误报 1',
        'value': 50,
        'percent': '50%',
        'attrs': {
            'role': 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100',
            'aria-valuenow': '50',
            'aria-valuetext': '待复核 2 / 总数 4，已确认 1，误报 1',
        },
    }
    expected_toggled_render = {
        **expected_render,
        'label': expected_render['label'] + '，仅看待复核',
        'attrs': {
            **expected_render['attrs'],
            'aria-valuetext': expected_render['attrs']['aria-valuetext'] + '，仅看待复核',
        },
    }
    assert result['before'] == expected
    assert result['afterToggle'] == expected
    assert result['initialRender'] == expected_render
    assert result['toggledRender'] == expected_toggled_render
    assert result['restoredRender'] == expected_render


def test_ui_review_queue_progress_markup_exists():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    line = next(line for line in html.splitlines() if 'id="issue-queue-progress"' in line)
    assert 'role="progressbar"' in line
    assert 'aria-label="复核队列进度"' in line
    assert 'aria-valuetext=' in line
    assert 'id="issue-queue-progress-label"' in line
    assert 'id="issue-queue-progress-percent"' in line


def test_ui_queue_progress_export_disabled_states():
    result = run_ui('''
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = false;
      state.audit = {audit_id: 'audit-1', status: 'completed',
        issues: [issue('a', 'confirmed')]};
      const notReady = exportQueueProgressDisabled();
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'running',
        issues: [issue('a', 'confirmed')]};
      const active = exportQueueProgressDisabled();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      const empty = exportQueueProgressDisabled();
      state.audit = {audit_id: 'audit-1', status: 'completed',
        issues: [issue('a', 'confirmed')]};
      const enabled = exportQueueProgressDisabled();
      return {notReady, active, empty, enabled};
    ''')
    assert result == {'notReady': True, 'active': True, 'empty': True, 'enabled': False}


def test_ui_queue_progress_export_csv_and_filename():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() { this.focused = true; },
        click() { this.clicked = true; }, remove() { this.removed = true; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobParts = [];
      let blobType = '';
      let blobUrl = '';
      globalThis.Blob = function Blob(parts, options) {
        blobParts = parts;
        blobType = options.type;
      };
      globalThis.URL = {
        createObjectURL: (blob) => { blobUrl = `blob:${blobType}`; return blobUrl; },
        revokeObjectURL: () => {}
      };
      let announcement = '';
      announce = (message) => { announcement = message; };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.reviews = new Map([
        [`${'a'.repeat(32)}`, 'confirmed'], [`${'b'.repeat(32)}`, 'false_positive']
      ]);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const button = document.getElementById('export-queue-progress');
      downloadQueueProgressCsv(button);
      return {
        csv: blobParts[0],
        blobType,
        filename: document.body.anchor.download,
        href: document.body.anchor.href,
        blobUrl,
        clicked: document.body.anchor.clicked,
        removed: document.body.anchor.removed,
        announcement,
        focused: button.focused,
        rows: queueProgressCsvRows()
      };
    ''')
    expected_rows = [
        ['unreviewed', 'total', 'reviewed', 'confirmed', 'false_positive', 'percent'],
        [2, 4, 2, 1, 1, 50],
    ]
    assert result['rows'] == expected_rows
    assert result['csv'] == (
        '\ufeffunreviewed,total,reviewed,confirmed,false_positive,percent\r\n'
        '2,4,2,1,1,50\r\n'
    )
    assert result['blobType'] == 'text/csv;charset=utf-8'
    assert result['filename'] == 'localguard-audit-1-queue-progress.csv'
    assert result['href'] == result['blobUrl']
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['announcement'] == '复核队列进度 CSV 已交给浏览器下载。'
    assert result['focused'] is True


def test_ui_queue_progress_export_markup_exists():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    line = next(line for line in html.splitlines() if 'id="issue-queue-progress"' in line)
    assert 'id="export-queue-progress"' in line
    assert 'class="button text-button"' in line
    assert 'disabled' in line
    assert '导出队列进度' in line


def test_ui_queue_progress_excludes_collapsed_groups():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, path, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other',
        locations: [{path, line: '11'}]});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'src/a.py', 'unreviewed'),
        issue('b', 'src/a.py', 'unreviewed'),
        issue('c', 'src/b.py', 'confirmed'),
        issue('d', 'src/b.py', 'unreviewed')
      ]};
      state.reviews = new Map([[`${'c'.repeat(32)}`, 'confirmed']]);
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      const before = issueQueueProgress();
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      const after = issueQueueProgress();
      renderIssueQueueProgress();
      return {
        before,
        after,
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext']
      };
    ''')
    assert result['before'] == {
        'unreviewed': 3, 'total': 4, 'reviewed': 1,
        'confirmed': 1, 'falsePositive': 0, 'percent': 25,
    }
    assert result['after'] == {
        'unreviewed': 1, 'total': 2, 'reviewed': 1,
        'confirmed': 1, 'falsePositive': 0, 'percent': 50,
    }
    expected_text = '待复核 1 / 总数 2，已确认 1，误报 0'
    assert result['label'] == expected_text
    assert result['valueText'] == expected_text


def test_ui_queue_progress_refreshes_after_poll_audit():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', category: 'other', review});
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.reviews = new Map([
        [`${'a'.repeat(32)}`, 'confirmed'], [`${'b'.repeat(32)}`, 'false_positive']
      ]);
      tool = async () => ({
        audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('a', 'confirmed'), issue('b', 'false_positive'),
          issue('c', 'unreviewed'), issue('d', 'unreviewed')]
      });
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      updateIssueGroupBulkButtons = () => {};
      const snapshots = [];
      const originalRenderQueueProgress = renderIssueQueueProgress;
      renderIssueQueueProgress = () => {
        snapshots.push(issueQueueProgress());
        originalRenderQueueProgress();
      };
      await pollAudit(0);
      return {
        snapshots,
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext'],
        count: state.audit.issues.length,
        seq: state.severityCountsSeq
      };
    })();
    ''')
    expected = {
        'unreviewed': 2, 'total': 4, 'reviewed': 2,
        'confirmed': 1, 'falsePositive': 1, 'percent': 50,
    }
    expected_text = '待复核 2 / 总数 4，已确认 1，误报 1'
    assert result == {
        'snapshots': [expected], 'label': expected_text, 'valueText': expected_text,
        'count': 4, 'seq': 1,
    }


def test_ui_queue_progress_poll_audit_ignores_stale_response():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', category: 'other', review});
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.reviews = new Map([[`${'a'.repeat(32)}`, 'confirmed']]);
      let resolveOld;
      const oldPromise = new Promise((resolve) => { resolveOld = resolve; });
      let calls = 0;
      tool = async () => {
        calls += 1;
        if (calls === 1) return oldPromise;
        return {audit_id: 'audit-1', status: 'completed', progress: 100,
          issues: [issue('a', 'confirmed')]};
      };
      renderAudit = () => {};
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      updateIssueGroupBulkButtons = () => {};
      const snapshots = [];
      const originalRenderQueueProgress = renderIssueQueueProgress;
      renderIssueQueueProgress = () => {
        snapshots.push(issueQueueProgress());
        originalRenderQueueProgress();
      };
      const oldPoll = pollAudit(0);
      const newPoll = pollAudit(0);
      await newPoll;
      resolveOld({audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('b', 'unreviewed'), issue('c', 'unreviewed')]});
      await oldPoll;
      return {
        snapshots,
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext'],
        count: state.audit.issues.length,
        seq: state.severityCountsSeq
      };
    })();
    ''')
    expected = {
        'unreviewed': 0, 'total': 1, 'reviewed': 1,
        'confirmed': 1, 'falsePositive': 0, 'percent': 100,
    }
    expected_text = '待复核 0 / 总数 1，已确认 1，误报 0'
    assert result == {
        'snapshots': [expected], 'label': expected_text, 'valueText': expected_text,
        'count': 1, 'seq': 2,
    }


def test_ui_queue_progress_refreshes_after_audit_adoption():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, indeterminate: false, scrollTop: 0,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, focus() {}, click() {},
        addEventListener() {}, querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderCoverage = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      updateControls = () => {};
      announce = () => {};
      populateFindingFilters = () => {};
      renderIssuePaginationNav = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      saveIssueGroupState = () => {};
      saveIssueFilterState = () => {};
      renderSeverityReviewProgress = () => {};
      renderSeverityFilterCounts = () => {};
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-old', status: 'completed',
        issues: [issue('old', 'unreviewed')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.issueSignature = '';
      state.issuePageSignature = '';
      const snapshots = [];
      const originalRenderQueueProgress = renderIssueQueueProgress;
      renderIssueQueueProgress = () => {
        snapshots.push(issueQueueProgress());
        originalRenderQueueProgress();
      };
      adoptAudit({
        audit_id: 'audit-new', status: 'completed',
        issues: [issue('a', 'confirmed'), issue('b', 'false_positive'),
          issue('c', 'unreviewed'), issue('d', 'unreviewed')]
      });
      return {
        snapshots,
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext'],
        count: state.audit.issues.length
      };
    })();
    ''')
    expected = {
        'unreviewed': 2, 'total': 4, 'reviewed': 2,
        'confirmed': 1, 'falsePositive': 1, 'percent': 50,
    }
    expected_text = '待复核 2 / 总数 4，已确认 1，误报 1'
    assert result == {
        'snapshots': [expected], 'label': expected_text,
        'valueText': expected_text, 'count': 4,
    }


def test_ui_queue_progress_shortcut_parse_guard_and_focus_restore():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        focused: false, dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, click() {}, focus() { this.focused = true; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      const makeEvent = (props) => Object.assign({
        ctrlKey: false, shiftKey: false, altKey: false, metaKey: false, key: '',
        preventDefault() { this.prevented = true; }
      }, props);
      const parsed = {
        lower: queueProgressShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'q'})),
        upper: queueProgressShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 'Q'})),
        noShift: queueProgressShortcutFromEvent(makeEvent({ctrlKey: true, key: 'q'})),
        withAlt: queueProgressShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, altKey: true, key: 'q'})),
        otherKey: queueProgressShortcutFromEvent(makeEvent({ctrlKey: true, shiftKey: true, key: 's'}))
      };
      const panelButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})};
      const panelInput = {tagName: 'INPUT', isContentEditable: false, closest: () => ({})};
      const outsideButton = {tagName: 'BUTTON', isContentEditable: false, closest: () => null};
      globalThis.document = {
        activeElement: panelButton,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let objectUrls = 0;
      globalThis.Blob = function Blob() {};
      globalThis.URL = {createObjectURL: () => { objectUrls += 1; return 'blob:queue'; }, revokeObjectURL: () => {}};
      announce = () => {};
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'unreviewed')
      ]};
      state.reviews = new Map([[`${'a'.repeat(32)}`, 'confirmed']]);
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const event = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const success = {
        handled: handleIssueQueueProgressShortcut(event),
        prevented: Boolean(event.prevented),
        objectUrls,
        focused: elements['export-queue-progress'].focused,
        filename: document.body.anchor?.download
      };
      state.ready = false;
      const notReadyEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const notReady = {
        handled: handleIssueQueueProgressShortcut(notReadyEvent),
        prevented: Boolean(notReadyEvent.prevented), objectUrls
      };
      state.ready = true;
      state.audit.status = 'running';
      const activeEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const active = {
        handled: handleIssueQueueProgressShortcut(activeEvent),
        prevented: Boolean(activeEvent.prevented), objectUrls
      };
      state.audit.status = 'completed';
      state.audit.issues = [];
      const emptyEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const empty = {
        handled: handleIssueQueueProgressShortcut(emptyEvent),
        prevented: Boolean(emptyEvent.prevented), objectUrls
      };
      state.audit.issues = [issue('a', 'confirmed'), issue('b', 'unreviewed')];
      document.activeElement = panelInput;
      const inputEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const input = {
        handled: handleIssueQueueProgressShortcut(inputEvent),
        prevented: Boolean(inputEvent.prevented), objectUrls
      };
      document.activeElement = outsideButton;
      const outsideEvent = makeEvent({ctrlKey: true, shiftKey: true, key: 'q'});
      const outside = {
        handled: handleIssueQueueProgressShortcut(outsideEvent),
        prevented: Boolean(outsideEvent.prevented), objectUrls
      };
      return {parsed, success, notReady, active, empty, input, outside};
    ''')
    assert result['parsed'] == {
        'lower': True, 'upper': True, 'noShift': False,
        'withAlt': False, 'otherKey': False,
    }
    assert result['success'] == {
        'handled': True, 'prevented': True, 'objectUrls': 1,
        'focused': True, 'filename': 'localguard-audit-1-queue-progress.csv',
    }
    for key in ('notReady', 'active', 'empty', 'input', 'outside'):
        assert result[key] == {'handled': False, 'prevented': False, 'objectUrls': 1}


def test_ui_queue_progress_ignores_inflight_poll_after_audit_adoption():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        checked: false, indeterminate: false, scrollTop: 0,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, focus() {}, click() {},
        addEventListener() {}, querySelectorAll: () => [],
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      clearIssueGroupState = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      setFilterSelectValue = () => {};
      applyIssueSearchValue = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderCoverage = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      loadReviewSummary = () => {};
      updateControls = () => {};
      announce = () => {};
      populateFindingFilters = () => {};
      renderIssuePaginationNav = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      saveIssueGroupState = () => {};
      saveIssueFilterState = () => {};
      renderSeverityReviewProgress = () => {};
      renderSeverityFilterCounts = () => {};
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-old', status: 'running',
        issues: [issue('old', 'unreviewed')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.issueSignature = '';
      state.issuePageSignature = '';
      let resolveOld;
      const oldResponse = new Promise((resolve) => { resolveOld = resolve; });
      tool = async () => oldResponse;
      const oldPoll = pollAudit(state.pollEpoch);
      const snapshots = [];
      const originalRenderQueueProgress = renderIssueQueueProgress;
      renderIssueQueueProgress = () => {
        snapshots.push(issueQueueProgress());
        originalRenderQueueProgress();
      };
      pollAudit = () => {};
      adoptAudit({
        audit_id: 'audit-new', status: 'completed',
        issues: [issue('a', 'confirmed'), issue('b', 'false_positive'),
          issue('c', 'unreviewed'), issue('d', 'unreviewed')]
      });
      const afterAdopt = {
        snapshots: [...snapshots],
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext']
      };
      resolveOld({audit_id: 'audit-old', status: 'completed', progress: 100,
        issues: [issue('old-a', 'unreviewed'), issue('old-b', 'unreviewed')]});
      await oldPoll;
      return {
        afterAdopt,
        snapshots,
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext'],
        auditId: state.audit.audit_id,
        count: state.audit.issues.length,
        seq: state.severityCountsSeq
      };
    })();
    ''')
    expected_progress = {
        'unreviewed': 2, 'total': 4, 'reviewed': 2,
        'confirmed': 1, 'falsePositive': 1, 'percent': 50,
    }
    expected_text = '待复核 2 / 总数 4，已确认 1，误报 1'
    assert result['afterAdopt'] == {
        'snapshots': [expected_progress], 'label': expected_text, 'valueText': expected_text,
    }
    assert result == {
        'afterAdopt': {
            'snapshots': [expected_progress], 'label': expected_text, 'valueText': expected_text,
        },
        'snapshots': [expected_progress],
        'label': expected_text,
        'valueText': expected_text,
        'auditId': 'audit-new',
        'count': 4,
        'seq': 2,
    }


def test_ui_queue_progress_csv_matches_collapsed_group_denominator():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, path, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other',
        locations: [{path, line: '11'}]});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'src/a.py', 'unreviewed'),
        issue('b', 'src/a.py', 'unreviewed'),
        issue('c', 'src/b.py', 'confirmed'),
        issue('d', 'src/b.py', 'unreviewed')
      ]};
      state.reviews = new Map([[`${'c'.repeat(32)}`, 'confirmed']]);
      state.severity = 'all';
      state.issueGroupMode = 'file';
      state.unreviewedOnly = false;
      state.issueCollapsedGroups = new Set(['file:src/a.py']);
      renderIssueQueueProgress();
      return {
        rows: queueProgressCsvRows(),
        csv: queueProgressCsv(),
        label: elements['issue-queue-progress-label'].textContent,
        valueText: elements['issue-queue-progress'].attrs['aria-valuetext']
      };
    ''')
    expected_rows = [
        ['unreviewed', 'total', 'reviewed', 'confirmed', 'false_positive', 'percent'],
        [1, 2, 1, 1, 0, 50],
    ]
    expected_text = '待复核 1 / 总数 2，已确认 1，误报 0'
    assert result['rows'] == expected_rows
    assert result['csv'] == (
        '\ufeffunreviewed,total,reviewed,confirmed,false_positive,percent\r\n'
        '1,2,1,1,0,50\r\n'
    )
    assert result['label'] == expected_text
    assert result['valueText'] == expected_text
    assert result['rows'][1][1] == 2


def test_ui_review_progress_bars_render_side_by_side_with_independent_aria():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    total_line = next(line for line in html.splitlines() if 'id="issue-review-progress"' in line)
    queue_line = next(line for line in html.splitlines() if 'id="issue-queue-progress"' in line)
    assert '<progress' in total_line and '<progress' in queue_line
    assert 'class="issue-review-progress"' in total_line
    assert 'class="issue-review-progress"' in queue_line
    assert 'aria-label="复核完成进度"' in total_line
    assert 'aria-label="复核队列进度"' in queue_line
    assert 'aria-valuetext="0%"' in total_line
    initial_text = '待复核 0 / 总数 0，已确认 0，误报 0'
    assert f'>{initial_text}</span>' in queue_line
    assert f'aria-valuetext="{initial_text}"' in queue_line
    assert html.index(total_line) < html.index(queue_line)

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: 0, hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      const totalProgress = makeElement('progress');
      totalProgress.id = 'issue-review-progress';
      totalProgress.value = 25;
      totalProgress.attrs = {
        role: 'progressbar', 'aria-label': '复核完成进度',
        'aria-valuemin': '0', 'aria-valuemax': '100',
        'aria-valuenow': '25', 'aria-valuetext': '25%'
      };
      const queueProgress = makeElement('progress');
      queueProgress.id = 'issue-queue-progress';
      elements[totalProgress.id] = totalProgress;
      elements[queueProgress.id] = queueProgress;
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.reviews = new Map([
        [`${'a'.repeat(32)}`, 'confirmed'], [`${'b'.repeat(32)}`, 'false_positive']
      ]);
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      renderIssueQueueProgress();
      return {
        total: {value: totalProgress.value, attrs: {...totalProgress.attrs}},
        queue: {value: queueProgress.value, attrs: {...queueProgress.attrs}}
      };
    ''')
    assert result['total'] == {
        'value': 25,
        'attrs': {
            'role': 'progressbar', 'aria-label': '复核完成进度',
            'aria-valuemin': '0', 'aria-valuemax': '100',
            'aria-valuenow': '25', 'aria-valuetext': '25%',
        },
    }
    assert result['queue'] == {
        'value': 50,
        'attrs': {
            'role': 'progressbar',
            'aria-valuemin': '0', 'aria-valuemax': '100',
            'aria-valuenow': '50',
            'aria-valuetext': '待复核 2 / 总数 4，已确认 1，误报 1',
        },
    }


def test_ui_queue_progress_export_requires_audit_id_and_filename_fallback():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() {}, click() { this.clicked = true; },
        focus() { this.focused = true; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let objectUrls = 0;
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => { objectUrls += 1; return 'blob:queue'; }, revokeObjectURL: () => {}};
      let announcement = '';
      announce = (message) => { announcement = message; };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review: 'unreviewed', category: 'other'});
      state.ready = true;
      state.audit = {audit_id: '', status: 'completed', issues: [issue('a')]};
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const button = document.getElementById('export-queue-progress');
      const disabled = exportQueueProgressDisabled();
      downloadQueueProgressCsv(button);
      return {
        filenames: {
          empty: queueProgressCsvFilename(''),
          whitespace: queueProgressCsvFilename('   '),
          valid: queueProgressCsvFilename('audit-1')
        },
        disabled,
        objectUrls,
        blobs,
        anchor: Boolean(document.body.anchor),
        announcement,
        focused: button.focused
      };
    ''')
    assert result == {
        'filenames': {
            'empty': 'localguard-audit-queue-progress.csv',
            'whitespace': 'localguard-audit-queue-progress.csv',
            'valid': 'localguard-audit-1-queue-progress.csv',
        },
        'disabled': True,
        'objectUrls': 0,
        'blobs': 0,
        'anchor': False,
        'announcement': '',
        'focused': False,
    }


def test_ui_queue_progress_export_button_syncs_after_poll_audit():
    result = run_ui('''return (async () => {
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const renderAuditStub = () => {};
      renderAudit = renderAuditStub;
      alertIn = () => {};
      schedulePoll = () => {};
      announce = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      renderSeverityFilterCounts = () => {};
      updateIssueGroupBulkButtons = () => {};
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review: 'unreviewed', category: 'other'});
      const freshData = () => ({audit_id: 'audit-1', status: 'completed', progress: 100,
        issues: [issue('a'), issue('b')]});
      state.ready = true;
      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      const button = document.getElementById('export-queue-progress');
      button.disabled = exportQueueProgressDisabled();
      const before = button.disabled;
      tool = async () => freshData();
      await pollAudit(0);
      const after = button.disabled;
      const computedAfter = exportQueueProgressDisabled();

      state.pollEpoch = 0;
      state.severityCountsSeq = 0;
      state.audit = {audit_id: 'audit-1', status: 'running', issues: []};
      button.disabled = true;
      let resolveOld;
      const oldPromise = new Promise((resolve) => { resolveOld = resolve; });
      let calls = 0;
      tool = async () => {
        calls += 1;
        return calls === 1 ? oldPromise : freshData();
      };
      const oldPoll = pollAudit(0);
      const newPoll = pollAudit(0);
      await newPoll;
      const afterNew = button.disabled;
      resolveOld({audit_id: 'audit-1', status: 'completed', progress: 100, issues: []});
      await oldPoll;
      return {
        before, after, computedAfter, afterNew,
        afterStale: button.disabled, count: state.audit.issues.length,
        seq: state.severityCountsSeq
      };
    })();
    ''')
    assert result == {
        'before': True,
        'after': False,
        'computedAfter': False,
        'afterNew': False,
        'afterStale': False,
        'count': 2,
        'seq': 2,
    }


def test_ui_queue_progress_shortcut_without_export_button_does_not_restore_focus():
    result = run_ui('''
      const elements = {};
      let focusCalls = 0;
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], clicked: false, removed: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() { this.removed = true; },
        click() { this.clicked = true; }, focus() { focusCalls += 1; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: {tagName: 'BUTTON', isContentEditable: false, closest: () => ({})},
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (id === 'export-queue-progress') return null;
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let objectUrls = 0;
      let blobs = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => { objectUrls += 1; return 'blob:queue'; }, revokeObjectURL: () => {}};
      let announcement = '';
      announce = (message) => { announcement = message; };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review: 'unreviewed', category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [issue('a')]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      const event = {
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 'q',
        preventDefault() { this.prevented = true; }
      };
      const handled = handleIssueQueueProgressShortcut(event);
      return {
        handled, prevented: Boolean(event.prevented), objectUrls, blobs,
        filename: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        focusCalls, announcement
      };
    ''')
    assert result == {
        'handled': True,
        'prevented': True,
        'objectUrls': 1,
        'blobs': 1,
        'filename': 'localguard-audit-1-queue-progress.csv',
        'clicked': True,
        'removed': True,
        'focusCalls': 0,
        'announcement': '复核队列进度 CSV 已交给浏览器下载。',
    }


def test_ui_queue_progress_csv_export_is_read_only_and_restores_focus():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, remove() { this.removed = true; }, click() { this.clicked = true; },
        focus(options) { this.focused = true; this.focusOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        body: {append(anchor) { document.body.anchor = anchor; }},
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let blobs = 0;
      let objectUrls = 0;
      globalThis.Blob = function Blob() { blobs += 1; };
      globalThis.URL = {createObjectURL: () => { objectUrls += 1; return 'blob:queue'; }, revokeObjectURL: () => {}};
      let announcement = '';
      announce = (message) => { announcement = message; };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.reviews = new Map([
        [`${'a'.repeat(32)}`, 'confirmed'], [`${'b'.repeat(32)}`, 'false_positive']
      ]);
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      state.selectedIssues = new Set();
      state.issueCollapsedGroups = new Set();
      const button = document.getElementById('export-queue-progress');
      button.disabled = exportQueueProgressDisabled();
      const snapshot = () => ({
        audit: {
          audit_id: state.audit.audit_id,
          status: state.audit.status,
          issues: state.audit.issues.map((item) => ({...item}))
        },
        issueCount: state.audit.issues.length,
        progress: issueQueueProgress(),
        buttonDisabled: button.disabled,
        ready: state.ready,
        severity: state.severity,
        groupMode: state.issueGroupMode,
        unreviewedOnly: state.unreviewedOnly,
        selectedCount: state.selectedIssues.size,
        collapsedCount: state.issueCollapsedGroups.size
      });
      const before = snapshot();
      downloadQueueProgressCsv(button);
      const after = snapshot();
      return {
        unchanged: JSON.stringify(before) === JSON.stringify(after),
        before,
        after,
        blobs,
        objectUrls,
        focused: button.focused,
        focusOptions: button.focusOptions,
        filename: document.body.anchor?.download,
        clicked: Boolean(document.body.anchor?.clicked),
        removed: Boolean(document.body.anchor?.removed),
        announcement
      };
    ''')
    assert result['unchanged'] is True
    assert result['before'] == result['after'] == {
        'audit': {
            'audit_id': 'audit-1',
            'status': 'completed',
            'issues': [
                {'id': 'a' * 32, 'title': 'Finding a', 'severity': 'high', 'review': 'confirmed',
                 'category': 'other', 'locations': [{'path': 'src/a.py', 'line': '11'}]},
                {'id': 'b' * 32, 'title': 'Finding b', 'severity': 'high', 'review': 'false_positive',
                 'category': 'other', 'locations': [{'path': 'src/b.py', 'line': '11'}]},
                {'id': 'c' * 32, 'title': 'Finding c', 'severity': 'high', 'review': 'unreviewed',
                 'category': 'other', 'locations': [{'path': 'src/c.py', 'line': '11'}]},
                {'id': 'd' * 32, 'title': 'Finding d', 'severity': 'high', 'review': 'unreviewed',
                 'category': 'other', 'locations': [{'path': 'src/d.py', 'line': '11'}]},
            ],
        },
        'issueCount': 4,
        'progress': {
            'unreviewed': 2, 'total': 4, 'reviewed': 2,
            'confirmed': 1, 'falsePositive': 1, 'percent': 50,
        },
        'buttonDisabled': False,
        'ready': True,
        'severity': 'all',
        'groupMode': 'flat',
        'unreviewedOnly': False,
        'selectedCount': 0,
        'collapsedCount': 0,
    }
    assert result['blobs'] == 1
    assert result['objectUrls'] == 1
    assert result['focused'] is True
    assert result['focusOptions'] == {'preventScroll': True}
    assert result['filename'] == 'localguard-audit-1-queue-progress.csv'
    assert result['clicked'] is True
    assert result['removed'] is True
    assert result['announcement'] == '复核队列进度 CSV 已交给浏览器下载。'


def test_ui_queue_progress_status_announces_only_signature_changes():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    status_line = next(line for line in html.splitlines() if 'id="issue-queue-progress-status"' in line)
    assert 'role="status"' in status_line
    assert 'aria-live="polite"' in status_line
    assert 'aria-atomic="true"' in status_line
    assert 'visually-hidden' in status_line

    result = run_ui('''
      const elements = {};
      const writes = [];
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      const status = makeElement('span');
      status.id = 'issue-queue-progress-status';
      Object.defineProperty(status, 'textContent', {
        get() { return this._text || ''; },
        set(value) { this._text = value; writes.push(value); }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (id === status.id) return status;
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;

      renderIssueQueueProgress();
      const afterFirst = [...writes];
      renderIssueQueueProgress();
      const afterRepeat = [...writes];

      state.audit.issues[0].review = 'unreviewed';
      state.audit.issues[2].review = 'confirmed';
      renderIssueQueueProgress();
      const afterSamePercent = [...writes];

      state.audit.issues[3].review = 'confirmed';
      renderIssueQueueProgress();
      const afterPercentChange = [...writes];

      state.unreviewedOnly = true;
      renderIssueQueueProgress();
      const afterScopeChange = [...writes];

      return {
        afterFirst, afterRepeat, afterSamePercent,
        afterPercentChange, afterScopeChange
      };
    ''')
    base_text = '复核队列进度：待复核 2 / 总数 4，已确认 1，误报 1'
    changed_text = '复核队列进度：待复核 1 / 总数 4，已确认 2，误报 1'
    scoped_text = changed_text + '，仅看待复核'
    assert result == {
        'afterFirst': [base_text],
        'afterRepeat': [base_text],
        'afterSamePercent': [base_text],
        'afterPercentChange': [base_text, changed_text],
        'afterScopeChange': [base_text, changed_text, scoped_text],
    }


def test_ui_queue_progress_label_aria_and_status_share_text_format():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
            elements[id].value = id.includes('search') ? '' : 'all';
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review, category: 'other'});
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [
        issue('a', 'confirmed'), issue('b', 'false_positive'),
        issue('c', 'unreviewed'), issue('d', 'unreviewed')
      ]};
      state.reviews = new Map();
      state.severity = 'all';
      state.issueGroupMode = 'flat';
      state.unreviewedOnly = false;
      const read = () => ({
        label: elements['issue-queue-progress-label'].textContent,
        aria: elements['issue-queue-progress'].attrs['aria-valuetext'],
        status: elements['issue-queue-progress-status'].textContent
      });
      renderIssueQueueProgress();
      const normal = read();
      state.unreviewedOnly = true;
      renderIssueQueueProgress();
      const scoped = read();
      return {normal, scoped};
    ''')
    base = '待复核 2 / 总数 4，已确认 1，误报 1'
    scoped = base + '，仅看待复核'
    assert result['normal'] == {
        'label': base,
        'aria': base,
        'status': '复核队列进度：' + base,
    }
    assert result['scoped'] == {
        'label': scoped,
        'aria': scoped,
        'status': '复核队列进度：' + scoped,
    }


def test_ui_jump_next_unreviewed_helper_render_disabled_and_focus():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    assert 'type="button"' in button_line
    assert 'disabled' in button_line
    assert '>下一待复核</button>' in button_line

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review_status) => ({id: id.repeat(32), title: `Finding ${id}`,
        review_status, severity: 'high', category: 'other'});
      const reviewed = issue('a', 'confirmed');
      const pending = issue('b', 'unreviewed');
      const pendingLater = issue('c', 'unreviewed');
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [reviewed, pending, pendingLater]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const button = document.getElementById('jump-next-unreviewed');
      const readButton = () => ({disabled: button.disabled, text: button.textContent});

      renderJumpNextUnreviewedButton();
      const enabled = {nextId: nextUnreviewedVisibleIssue()?.id, ...readButton()};

      state.audit.issues = [reviewed];
      renderJumpNextUnreviewedButton();
      const noPendingIssue = nextUnreviewedVisibleIssue();
      const noPending = {nextId: noPendingIssue ? noPendingIssue.id : null, ...readButton()};

      state.audit.issues = [];
      renderJumpNextUnreviewedButton();
      const empty = readButton();

      state.audit.issues = [reviewed, pending];
      state.ready = false;
      renderJumpNextUnreviewedButton();
      const notReady = readButton();

      state.ready = true;
      isActive = () => true;
      renderJumpNextUnreviewedButton();
      const active = readButton();
      const blockedWhenActive = jumpToNextUnreviewed();

      isActive = () => false;
      const list = document.getElementById('issues-list');
      const wrongTarget = makeElement('input');
      wrongTarget.dataset.focusKey = `select:${reviewed.id}`;
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      let renders = 0;
      renderIssues = () => { renders += 1; };
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [wrongTarget, target] : [];
      const jumped = jumpToNextUnreviewed();
      return {
        enabled, noPending, empty, notReady, active,
        blockedWhenActive, jumped,
        renders, selectedIssue: state.selectedIssue,
        targetFocused: target.focused,
        targetFocusOptions: target.focusOptions,
        targetScrollOptions: target.scrollOptions,
        wrongTargetFocused: wrongTarget.focused
      };
    ''')
    pending_id = 'b' * 32
    assert result['enabled'] == {
        'nextId': pending_id, 'disabled': False, 'text': '下一待复核',
    }
    assert result['noPending'] == {'nextId': None, 'disabled': True, 'text': '无待复核'}
    assert result['empty'] == {'disabled': True, 'text': '无待复核'}
    assert result['notReady'] == {'disabled': True, 'text': '下一待复核'}
    assert result['active'] == {'disabled': True, 'text': '下一待复核'}
    assert result['blockedWhenActive'] is False
    assert result['jumped'] is True
    assert result['renders'] == 1
    assert result['selectedIssue'] == pending_id
    assert result['targetFocused'] is True
    assert result['targetFocusOptions'] == {'preventScroll': True}
    assert result['wrongTargetFocused'] is False


def test_ui_jump_next_unreviewed_shortcut_parse_guard_and_focus():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const event = (overrides = {}) => ({
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 'n',
        preventDefault() { this.prevented = true; },
        ...overrides
      });
      const parsed = {
        lower: jumpNextUnreviewedShortcutFromEvent(event()),
        upper: jumpNextUnreviewedShortcutFromEvent(event({key: 'N'})),
        noCtrl: jumpNextUnreviewedShortcutFromEvent(event({ctrlKey: false})),
        noShift: jumpNextUnreviewedShortcutFromEvent(event({shiftKey: false})),
        alt: jumpNextUnreviewedShortcutFromEvent(event({altKey: true})),
        meta: jumpNextUnreviewedShortcutFromEvent(event({metaKey: true})),
        otherKey: jumpNextUnreviewedShortcutFromEvent(event({key: 'q'})),
        missing: jumpNextUnreviewedShortcutFromEvent(null)
      };
      issuePanelKeyboardTarget = () => true;
      jumpNextUnreviewedDisabled = () => true;
      const disabledEvent = event();
      const disabled = {
        handled: handleJumpNextUnreviewedShortcut(disabledEvent),
        prevented: Boolean(disabledEvent.prevented)
      };

      jumpNextUnreviewedDisabled = () => false;
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review_status: 'unreviewed', category: 'other'});
      const pending = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      let renders = 0;
      renderIssues = () => { renders += 1; };
      const enabledEvent = event();
      const handled = handleJumpNextUnreviewedShortcut(enabledEvent);
      return {
        parsed, disabled, handled,
        prevented: Boolean(enabledEvent.prevented), renders,
        selectedIssue: state.selectedIssue,
        targetFocused: target.focused,
        targetFocusOptions: target.focusOptions,
        targetScrollOptions: target.scrollOptions
      };
    ''')
    pending_id = 'b' * 32
    assert result['parsed'] == {
        'lower': True, 'upper': True,
        'noCtrl': False, 'noShift': False,
        'alt': False, 'meta': False, 'otherKey': False, 'missing': False,
    }
    assert result['disabled'] == {'handled': False, 'prevented': False}
    assert result['handled'] is True
    assert result['prevented'] is True
    assert result['renders'] == 1
    assert result['selectedIssue'] == pending_id
    assert result['targetFocused'] is True
    assert result['targetFocusOptions'] == {'preventScroll': True}
    assert result['targetScrollOptions'] == {
        'block': 'center', 'inline': 'nearest', 'behavior': 'auto',
    }


def test_ui_jump_next_unreviewed_cycles_and_wraps():
    result = run_ui('''
      const elements = {};
      const focusOrder = [];
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {},
        focus(options) {
          this.focused = true;
          this.focusOptions = options;
          focusOrder.push(this.dataset.focusKey);
        },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review_status) => ({id: id.repeat(32), title: `Finding ${id}`,
        review_status, severity: 'high', category: 'other'});
      const reviewed = issue('a', 'confirmed');
      const pending = [issue('b', 'unreviewed'), issue('c', 'unreviewed'), issue('d', 'unreviewed')];
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [reviewed, ...pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issuePanelKeyboardTarget = () => true;
      jumpNextUnreviewedDisabled = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const targets = pending.map((item) => {
        const target = makeElement('input');
        target.dataset.focusKey = `select:${item.id}`;
        return target;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? targets : [];
      const clicked = [
        jumpToNextUnreviewed(),
        jumpToNextUnreviewed(),
        jumpToNextUnreviewed(),
        jumpToNextUnreviewed()
      ];
      const clickedSelection = state.selectedIssue;
      const clickedOrder = [...focusOrder];
      const shortcutEvent = {
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 'N',
        preventDefault() { this.prevented = true; }
      };
      const shortcutHandled = handleJumpNextUnreviewedShortcut(shortcutEvent);
      return {
        clicked,
        clickedSelection,
        clickedOrder,
        order: [...focusOrder],
        shortcutHandled,
        shortcutPrevented: Boolean(shortcutEvent.prevented),
        shortcutSelection: state.selectedIssue,
        focusOptions: targets[0].focusOptions,
        scrollOptions: targets[0].scrollOptions
      };
    ''')
    ids = ['b' * 32, 'c' * 32, 'd' * 32]
    assert result['clicked'] == [True, True, True, True]
    assert result['clickedSelection'] == ids[0]
    assert result['clickedOrder'] == [f'select:{issue_id}' for issue_id in ids + [ids[0]]]
    assert result['shortcutHandled'] is True
    assert result['shortcutPrevented'] is True
    assert result['shortcutSelection'] == ids[1]
    assert result['order'] == [f'select:{issue_id}' for issue_id in ids + [ids[0], ids[1]]]
    assert result['focusOptions'] == {'preventScroll': True}
    assert result['scrollOptions'] == {'block': 'center', 'inline': 'nearest', 'behavior': 'auto'}


def test_ui_jump_next_unreviewed_restarts_after_manual_reviewed_selection():
    result = run_ui('''
      const elements = {};
      const focusOrder = [];
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {},
        focus() { focusOrder.push(this.dataset.focusKey); },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review_status) => ({id: id.repeat(32), title: `Finding ${id}`,
        review_status, severity: 'high', category: 'other'});
      const reviewed = issue('a', 'confirmed');
      const pending = [issue('b', 'unreviewed'), issue('c', 'unreviewed'), issue('d', 'unreviewed')];
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = 'c'.repeat(32);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [reviewed, ...pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        return [...pending, reviewed].map((item) => {
          const target = makeElement('input');
          target.dataset.focusKey = `select:${item.id}`;
          return target;
        });
      };
      const fromPending = nextUnreviewedVisibleIssue()?.id;
      jumpToNextUnreviewed();
      state.selectedIssue = reviewed.id;
      const helperAfterReviewed = nextUnreviewedVisibleIssue()?.id;
      jumpToNextUnreviewed();
      const selectionAfterReviewed = state.selectedIssue;
      state.selectedIssue = 'z'.repeat(32);
      const helperAfterUnknown = nextUnreviewedVisibleIssue()?.id;
      return {
        fromPending,
        helperAfterReviewed,
        helperAfterUnknown,
        order: [...focusOrder],
        selectionAfterReviewed
      };
    ''')
    ids = ['b' * 32, 'c' * 32, 'd' * 32]
    assert result['fromPending'] == ids[2]
    assert result['helperAfterReviewed'] == ids[0]
    assert result['helperAfterUnknown'] == ids[0]
    assert result['order'] == [f'select:{issue_id}' for issue_id in [ids[2], ids[0]]]
    assert result['selectionAfterReviewed'] == ids[0]


def test_ui_jump_next_unreviewed_expands_collapsed_group_before_focus():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const list = document.getElementById('issues-list');
      list.querySelectorAll = () => [];
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      let renders = 0;
      renderIssues = () => {
        renders += 1;
        list.querySelectorAll = (selector) => {
          if (selector !== '[data-focus-key]') return [];
          return state.issueCollapsedGroups.has('file:src/b.py') ? [] : [target];
        };
      };
      const collapsedBefore = isIssueGroupCollapsed('file:src/b.py');
      const handled = jumpToNextUnreviewed();
      return {
        collapsedBefore,
        collapsedAfter: isIssueGroupCollapsed('file:src/b.py'),
        handled, renders, selectedIssue: state.selectedIssue,
        focused: target.focused, focusOptions: target.focusOptions,
        scrollOptions: target.scrollOptions
      };
    ''')
    assert result == {
        'collapsedBefore': True,
        'collapsedAfter': False,
        'handled': True,
        'renders': 1,
        'selectedIssue': 'b' * 32,
        'focused': True,
        'focusOptions': {'preventScroll': True},
        'scrollOptions': {'block': 'center', 'inline': 'nearest', 'behavior': 'auto'},
    }


def test_ui_jump_next_unreviewed_persists_expanded_group_across_audit_switch():
    result = run_ui('''
      const elements = {};
      const store = new Map();
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], children: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...items) { this.children.push(...items); },
        replaceChildren(...items) { this.children = items; },
        addEventListener() {}, contains() { return false; },
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      populateFindingFilters = () => {};
      renderSeverityReviewProgress = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      renderSeverityFilterCounts = () => {};
      stopPolling = () => {};
      clearIssueFilterState = () => {};
      loadIssueFilterState = () => null;
      restoreIssueFilterState = () => {};
      setUnreviewedOnly = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        return state.issueCollapsedGroups.has('file:src/b.py') ? [] : [target];
      };
      const handled = jumpToNextUnreviewed();
      const key = issueGroupStateKey('audit-1');
      const savedAfterJump = JSON.parse(localStorage.getItem(key));
      adoptAudit({audit_id: 'audit-2', status: 'completed', issues: []});
      const savedAfterSwitch = JSON.parse(localStorage.getItem(key));
      adoptAudit({audit_id: 'audit-1', status: 'completed', issues: [pending]});
      return {
        handled,
        focused: target.focused,
        savedAfterJump,
        savedAfterSwitch,
        collapsedAfterReturn: [...state.issueCollapsedGroups],
        modeAfterReturn: state.issueGroupMode
      };
    ''')
    assert result['handled'] is True
    assert result['focused'] is True
    assert result['savedAfterJump'] == {'mode': 'file', 'collapsed': []}
    assert result['savedAfterSwitch'] == {'mode': 'file', 'collapsed': []}
    assert result['collapsedAfterReturn'] == []
    assert result['modeAfterReturn'] == 'file'


def test_ui_jump_next_unreviewed_collapse_all_and_expand_all_are_independent():
    result = run_ui('''
      const elements = {};
      const store = new Map();
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const issue = (id, review_status, path) => ({id: id.repeat(32), title: `Finding ${id}`,
        review_status, severity: 'high', category: 'other',
        locations: [{path, line: '11'}]});
      const pending = issue('b', 'unreviewed', 'src/b.py');
      const reviewed = issue('c', 'confirmed', 'src/c.py');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py', 'file:src/c.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending, reviewed]};
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        return state.issueCollapsedGroups.has('file:src/b.py') ? [] : [target];
      };
      let renders = 0;
      renderIssues = () => { renders += 1; saveIssueGroupState(); };
      const key = issueGroupStateKey('audit-1');
      const readSaved = () => JSON.parse(localStorage.getItem(key)).collapsed;

      const handled = jumpToNextUnreviewed();
      const afterJump = {
        collapsed: [...state.issueCollapsedGroups], saved: readSaved(),
        selectedIssue: state.selectedIssue, focused: target.focused
      };
      setAllIssueGroupsCollapsedAndSave(true);
      const afterCollapseAll = {
        collapsed: [...state.issueCollapsedGroups], saved: readSaved(),
        selectedIssue: state.selectedIssue
      };
      setAllIssueGroupsCollapsedAndSave(false);
      const afterExpandAll = {
        collapsed: [...state.issueCollapsedGroups], saved: readSaved(),
        selectedIssue: state.selectedIssue
      };
      return {handled, renders, afterJump, afterCollapseAll, afterExpandAll};
    ''')
    pending_id = 'b' * 32
    assert result['handled'] is True
    assert result['renders'] == 3
    assert result['afterJump'] == {
        'collapsed': ['file:src/c.py'],
        'saved': ['file:src/c.py'],
        'selectedIssue': pending_id,
        'focused': True,
    }
    assert result['afterCollapseAll']['selectedIssue'] == pending_id
    assert set(result['afterCollapseAll']['collapsed']) == {'file:src/b.py', 'file:src/c.py'}
    assert set(result['afterCollapseAll']['saved']) == {'file:src/b.py', 'file:src/c.py'}
    assert result['afterExpandAll'] == {
        'collapsed': [],
        'saved': [],
        'selectedIssue': pending_id,
    }


def test_ui_jump_next_unreviewed_preserves_scroll_and_focuses_expanded_target():
    result = run_ui('''
      const elements = {};
      const store = new Map();
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], children: [], scrollTop: 0,
        classList: {toggle() {}, remove() {}, add() {}},
        append(...items) { this.children.push(...items); },
        replaceChildren(...items) { this.children = items; },
        addEventListener() {}, contains() { return false; },
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      populateFindingFilters = () => {};
      renderSeverityReviewProgress = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      renderSeverityFilterCounts = () => {};
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const button = document.getElementById('jump-next-unreviewed');
      document.activeElement = button;
      const list = document.getElementById('issues-list');
      list.scrollTop = 240;
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        return state.issueCollapsedGroups.has('file:src/b.py') ? [] : [target];
      };
      const handled = jumpToNextUnreviewed();
      return {
        handled,
        scrollTop: list.scrollTop,
        targetInExpandedGroup: !state.issueCollapsedGroups.has('file:src/b.py'),
        focused: target.focused,
        focusOptions: target.focusOptions,
        scrollOptions: target.scrollOptions,
        saved: JSON.parse(localStorage.getItem(issueGroupStateKey('audit-1'))).collapsed,
        selectedIssue: state.selectedIssue
      };
    ''')
    assert result == {
        'handled': True,
        'scrollTop': 240,
        'targetInExpandedGroup': True,
        'focused': True,
        'focusOptions': {'preventScroll': True},
        'scrollOptions': {'block': 'center', 'inline': 'nearest', 'behavior': 'auto'},
        'saved': [],
        'selectedIssue': 'b' * 32,
    }


def test_ui_jump_next_unreviewed_announces_target_and_stays_silent_on_failure():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review_status, title, path) => ({id: id.repeat(32), title,
        review_status, severity: 'high', category: 'other',
        locations: [{path, line: '11'}]});
      const pending = issue('b', 'unreviewed', 'Finding b', 'src/b.py');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const status = document.getElementById('issue-copy-status');
      status.textContent = '';
      const handled = jumpToNextUnreviewed();
      const success = {
        handled, status: status.textContent, selectedIssue: state.selectedIssue,
        focused: target.focused
      };

      status.textContent = '';
      state.selectedIssue = '';
      const noLocation = {id: 'd'.repeat(32), title: 'Finding d', severity: 'high',
        review_status: 'unreviewed', category: 'other'};
      state.audit.issues = [noLocation];
      target.dataset.focusKey = `select:${noLocation.id}`;
      const noLocationHandled = jumpToNextUnreviewed();
      const noLocationResult = {
        handled: noLocationHandled, status: status.textContent,
        selectedIssue: state.selectedIssue
      };

      status.textContent = '';
      state.selectedIssue = '';
      state.audit.issues = [issue('c', 'confirmed', 'Finding c', 'src/c.py')];
      const noPendingHandled = jumpToNextUnreviewed();
      const noPending = {
        handled: noPendingHandled, status: status.textContent,
        selectedIssue: state.selectedIssue
      };

      state.audit.issues = [pending];
      state.ready = false;
      status.textContent = '';
      const disabledHandled = jumpToNextUnreviewed();
      const disabled = {
        handled: disabledHandled, status: status.textContent,
        selectedIssue: state.selectedIssue
      };
      return {success, noLocationResult, noPending, disabled};
    ''')
    pending_id = 'b' * 32
    assert result['success'] == {
        'handled': True,
        'status': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
        'selectedIssue': pending_id,
        'focused': True,
    }
    assert result['noLocationResult'] == {
        'handled': True,
        'status': '已跳到：Finding d · 待复核 · 高危',
        'selectedIssue': 'd' * 32,
    }
    assert result['noPending'] == {
        'handled': False, 'status': '', 'selectedIssue': '',
    }
    assert result['disabled'] == {
        'handled': False, 'status': '', 'selectedIssue': '',
    }


def test_ui_jump_next_unreviewed_shortcut_uses_single_announcement_path():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      let statusWrites = 0;
      let announces = 0;
      const originalSetIssueCopyStatus = setIssueCopyStatus;
      const originalAnnounce = announce;
      setIssueCopyStatus = (...args) => {
        statusWrites += 1;
        originalSetIssueCopyStatus(...args);
      };
      announce = (message) => {
        announces += 1;
        originalAnnounce(message);
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      issuePanelKeyboardTarget = () => true;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const event = {
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 'N',
        preventDefault() { this.prevented = true; }
      };
      const shortcutHandled = handleJumpNextUnreviewedShortcut(event);
      const status = document.getElementById('issue-copy-status');
      const afterShortcut = {
        handled: shortcutHandled, prevented: Boolean(event.prevented),
        status: status.textContent, statusWrites, announces,
        selectedIssue: state.selectedIssue
      };
      const buttonHandled = jumpToNextUnreviewed();
      const afterButton = {
        handled: buttonHandled, status: status.textContent,
        statusWrites, announces, selectedIssue: state.selectedIssue
      };
      return {afterShortcut, afterButton, announcement: document.getElementById('announcement').textContent};
    ''')
    expected_status = '已跳到：Finding b（src/b.py:11）· 待复核 · 高危'
    assert result['afterShortcut'] == {
        'handled': True,
        'prevented': True,
        'status': expected_status,
        'statusWrites': 1,
        'announces': 0,
        'selectedIssue': 'b' * 32,
    }
    assert result['afterButton'] == {
        'handled': True,
        'status': expected_status + ' · 已跳过 1 条',
        'statusWrites': 2,
        'announces': 0,
        'selectedIssue': 'b' * 32,
    }
    assert result['announcement'] == ''


def test_ui_jump_next_unreviewed_announcement_does_not_steal_focus():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const classes = new Set();
        return {
          tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
          dataset: {}, attrs: {}, className: '', options: [], focused: false,
          classes,
          classList: {
            add: (name) => classes.add(name),
            remove: (name) => classes.delete(name),
            toggle: (name, force) => {
              if (force === undefined) {
                if (classes.has(name)) classes.delete(name); else classes.add(name);
              } else if (force) classes.add(name);
              else classes.delete(name);
            },
            contains: (name) => classes.has(name)
          },
          append() {}, replaceChildren() {}, addEventListener() {},
          focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
          scrollIntoView(options) { this.scrollOptions = options; },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; }
        };
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const button = document.getElementById('jump-next-unreviewed');
      document.activeElement = button;
      const handled = jumpToNextUnreviewed();
      const status = document.getElementById('issue-copy-status');
      return {
        handled,
        activeIsTarget: document.activeElement === target,
        activeIsStatus: document.activeElement === status,
        statusText: status.textContent,
        statusVisuallyHidden: status.classList.contains('visually-hidden'),
        selectedIssue: state.selectedIssue
      };
    ''')
    assert result == {
        'handled': True,
        'activeIsTarget': True,
        'activeIsStatus': False,
        'statusText': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
        'statusVisuallyHidden': True,
        'selectedIssue': 'b' * 32,
    }


def test_ui_jump_next_unreviewed_announcement_is_cleared_after_delay():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const classes = new Set();
        return {
          tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
          dataset: {}, attrs: {}, className: '', options: [], focused: false,
          classList: {
            add: (name) => classes.add(name),
            remove: (name) => classes.delete(name),
            toggle: (name, force) => {
              if (force === undefined) {
                if (classes.has(name)) classes.delete(name); else classes.add(name);
              } else if (force) classes.add(name);
              else classes.delete(name);
            },
            contains: (name) => classes.has(name)
          },
          append() {}, replaceChildren() {}, addEventListener() {}, focus() {}, scrollIntoView() {},
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; }
        };
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const status = document.getElementById('issue-copy-status');
      return (async () => {
        const handled = jumpToNextUnreviewed();
        const before = {
          handled, text: status.textContent, visuallyHidden: status.classList.contains('visually-hidden')
        };
        await new Promise((resolve) => setTimeout(resolve, 3100));
        return {
          before,
          after: {text: status.textContent, visuallyHidden: status.classList.contains('visually-hidden')}
        };
      })();
    ''', real_timers=True)
    assert result['before'] == {
        'handled': True,
        'text': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
        'visuallyHidden': True,
    }
    assert result['after'] == {'text': '', 'visuallyHidden': False}


def test_ui_jump_next_unreviewed_clears_previous_announcement_timer():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const classes = new Set();
        return {
          tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
          dataset: {}, attrs: {}, className: '', options: [], focused: false,
          classList: {
            add: (name) => classes.add(name),
            remove: (name) => classes.delete(name),
            toggle: (name, force) => {
              if (force === undefined) {
                if (classes.has(name)) classes.delete(name); else classes.add(name);
              } else if (force) classes.add(name);
              else classes.delete(name);
            },
            contains: (name) => classes.has(name)
          },
          append() {}, replaceChildren() {}, addEventListener() {}, focus() {}, scrollIntoView() {},
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; }
        };
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const nativeSetTimeout = setTimeout;
      const nativeClearTimeout = clearTimeout;
      const created = [];
      const cleared = [];
      setTimeout = (fn, delay) => {
        const timer = nativeSetTimeout(fn, delay);
        created.push(timer);
        return timer;
      };
      clearTimeout = (timer) => {
        cleared.push(timer);
        nativeClearTimeout(timer);
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [issue('b', 'Finding b')]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const status = document.getElementById('issue-copy-status');
      return (async () => {
        target.dataset.focusKey = `select:${'b'.repeat(32)}`;
        jumpToNextUnreviewed();
        const firstTimer = created[created.length - 1];
        const firstText = status.textContent;
        state.audit.issues = [issue('c', 'Finding c')];
        target.dataset.focusKey = `select:${'c'.repeat(32)}`;
        jumpToNextUnreviewed();
        const secondTimer = created[created.length - 1];
        const before = {
          firstTimerCleared: cleared.includes(firstTimer),
          timerCount: created.length,
          latestText: status.textContent,
          firstText
        };
        await new Promise((resolve) => setTimeout(resolve, 3100));
        return {
          before,
          after: {text: status.textContent, visuallyHidden: status.classList.contains('visually-hidden')},
          secondTimerKept: !cleared.includes(secondTimer)
        };
      })();
    ''', real_timers=True)
    assert result['before'] == {
        'firstTimerCleared': True,
        'timerCount': 2,
        'latestText': '已跳到：Finding c（src/c.py:11）· 待复核 · 高危',
        'firstText': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
    }
    assert result['after'] == {'text': '', 'visuallyHidden': False}
    assert result['secondTimerKept'] is True


def test_ui_jump_next_unreviewed_button_title_documents_shortcut():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    assert 'title="跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）"' in button_line
    assert 'aria-keyshortcuts="Ctrl+Shift+N"' in button_line
    assert 'disabled' in button_line


def test_ui_jump_next_unreviewed_shortcut_parser_matches_aria_keyshortcuts():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    shortcut = button_line.split('aria-keyshortcuts="', 1)[1].split('"', 1)[0]
    assert shortcut == 'Ctrl+Shift+N'
    result = run_ui('''
      const parts = input.shortcut.split('+');
      const key = parts[parts.length - 1];
      const event = {
        ctrlKey: parts.includes('Ctrl'), shiftKey: parts.includes('Shift'),
        altKey: parts.includes('Alt'), metaKey: parts.includes('Meta'), key
      };
      return {
        shortcut: input.shortcut,
        key,
        uppercase: jumpNextUnreviewedShortcutFromEvent(event),
        lowercase: jumpNextUnreviewedShortcutFromEvent({...event, key: key.toLowerCase()}),
        wrongModifier: jumpNextUnreviewedShortcutFromEvent({...event, shiftKey: false})
      };
    ''', {'shortcut': shortcut})
    assert result == {
        'shortcut': 'Ctrl+Shift+N',
        'key': 'N',
        'uppercase': True,
        'lowercase': True,
        'wrongModifier': False,
    }


def test_ui_jump_next_unreviewed_shortcut_is_blocked_when_button_disabled():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    assert 'aria-keyshortcuts="Ctrl+Shift+N"' in button_line
    assert 'disabled' in button_line

    result = run_ui('''
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {id, attrs: {}, classList: {toggle() {}, remove() {}, add() {}}};
          return elements[id];
        },
        createElement: () => ({classList: {toggle() {}, remove() {}, add() {}}})
      };
      let jumpCalls = 0;
      jumpToNextUnreviewed = () => { jumpCalls += 1; return true; };
      state.ready = false;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issuePanelKeyboardTarget = () => true;
      const event = {
        ctrlKey: true, shiftKey: true, altKey: false, metaKey: false, key: 'N',
        preventDefault() { this.prevented = true; }
      };
      const handled = handleJumpNextUnreviewedShortcut(event);
      return {
        handled, jumpCalls, prevented: Boolean(event.prevented),
        disabled: jumpNextUnreviewedDisabled()
      };
    ''')
    assert result == {
        'handled': False,
        'jumpCalls': 0,
        'prevented': False,
        'disabled': True,
    }


def test_ui_jump_next_unreviewed_disabled_state_has_visual_feedback():
    root = Path(__file__).resolve().parents[1]
    css = (root / 'localguard' / 'static' / 'style.css').read_text(encoding='utf-8')
    disabled_rule = next(line for line in css.splitlines() if 'button:disabled' in line)
    assert 'cursor: not-allowed' in disabled_rule
    assert 'opacity:' in disabled_rule

    html = (root / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    assert 'disabled' in button_line

    result = run_ui('''
      const elements = {};
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) elements[id] = {id, textContent: '', disabled: false};
          return elements[id];
        },
        createElement: () => ({classList: {toggle() {}, remove() {}, add() {}}})
      };
      nextUnreviewedVisibleIssue = () => null;
      jumpNextUnreviewedDisabled = () => true;
      renderJumpNextUnreviewedButton();
      const button = document.getElementById('jump-next-unreviewed');
      return {text: button.textContent, disabled: button.disabled};
    ''')
    assert result == {'text': '无待复核', 'disabled': True}


def test_ui_jump_next_unreviewed_expands_render_limit_for_paginated_target():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const items = Array.from({length: 60}, (_, index) => ({
        id: String(index).padStart(32, '0'), title: `Finding ${index}`,
        review_status: index === 55 ? 'unreviewed' : 'confirmed',
        severity: 'high', category: 'other',
        locations: [{path: 'src/page.py', line: String(index + 1)}]
      }));
      const pending = items[55];
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueRenderLimit = 50;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: items};
      issues = () => items;
      visibleIssues = () => items;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      nextUnreviewedVisibleIssue = () => pending;
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      let renders = 0;
      renderIssues = () => {
        renders += 1;
        target.dataset.focusKey = `select:${pending.id}`;
        const rendered = items.slice(0, state.issueRenderLimit).some((item) => item.id === pending.id);
        list.querySelectorAll = (selector) => {
          if (selector !== '[data-focus-key]') return [];
          return rendered ? [target] : [];
        };
      };
      const handled = jumpToNextUnreviewed();
      const status = document.getElementById('issue-copy-status');
      return {
        handled, renders, renderLimit: state.issueRenderLimit, status: status.textContent,
        focused: target.focused, selectedIssue: state.selectedIssue
      };
    ''')
    assert result == {
        'handled': True,
        'renders': 2,
        'renderLimit': 56,
        'status': '已跳到：Finding 55（src/page.py:56）· 待复核 · 高危',
        'focused': True,
        'selectedIssue': '0' * 30 + '55',
    }


def test_ui_jump_render_limit_expansion_is_not_persisted_or_kept_across_audits():
    result = run_ui('''
      const elements = {};
      const makeElement = () => ({
        id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], children: [],
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener() {}, focus() {}, scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; },
        cloneNode() { return makeElement(); }
      });
      globalThis.document = {
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement();
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: () => makeElement()
      };
      const writes = [];
      globalThis.localStorage = {
        getItem: () => null,
        setItem: (key, value) => writes.push({key, value}),
        removeItem: () => {}
      };
      state.ready = true;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      state.issueRenderLimit = 56;
      state.groupSummaryText = '';
      state.unreviewedOnly = false;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all'});
      combinedIssueSearchValue = () => '';
      issueGroupMode = () => 'flat';
      issueSortMode = () => 'risk';
      saveIssueFilterState();
      const saved = JSON.parse(writes[0].value);

      stopPolling = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      setUnreviewedOnly = () => {};
      restoreIssueFilterState = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      isActive = () => false;
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};

      adoptAudit({audit_id: 'audit-2', status: 'queued'});
      const afterSwitch = state.issueRenderLimit;
      adoptAudit({audit_id: 'audit-1', status: 'queued'});
      const afterReturn = state.issueRenderLimit;
      return {
        key: writes[0].key,
        saved,
        afterSwitch,
        afterReturn
      };
    ''')
    assert result['key'] == 'localguard.issueFilterState.v1:audit-1'
    assert 'issueRenderLimit' not in result['saved']
    assert 'issuePageSignature' not in result['saved']
    assert result['saved']['mode'] == 'flat'
    assert result['afterSwitch'] == 50
    assert result['afterReturn'] == 50


def test_ui_jump_next_unreviewed_marks_selected_card_and_focus_matches():
    css = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'style.css').read_text(encoding='utf-8')
    selected_rule = next(line for line in css.splitlines() if '.issue-card.selected' in line)
    assert 'box-shadow' in selected_rule

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [],
        classList: {add() {}, remove() {}, toggle() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [pending]};
      issues = () => [pending];
      visibleIssues = () => [pending];
      isActive = () => false;
      issueGroupMode = () => 'flat';
      nextUnreviewedVisibleIssue = () => pending;
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(pending);
        const findFocus = (node, key) => {
          if (!node || typeof node !== 'object') return null;
          if (node.dataset?.focusKey === key) return node;
          for (const child of node.children || []) {
            const found = findFocus(child, key);
            if (found) return found;
          }
          return null;
        };
        const focusKey = `select:${pending.id}`;
        list.querySelectorAll = (selector) => {
          if (selector !== '[data-focus-key]') return [];
          const target = findFocus(card, focusKey);
          return target ? [target] : [];
        };
      };
      const handled = jumpToNextUnreviewed();
      const active = document.activeElement;
      return {
        handled, selectedIssue: state.selectedIssue, cardClassName: card.className,
        activeFocusKey: active?.dataset.focusKey,
        focusedCardSelected: card.className.split(' ').includes('selected')
      };
    ''')
    assert result['handled'] is True
    assert result['selectedIssue'] == 'b' * 32
    assert result['focusedCardSelected'] is True
    assert result['activeFocusKey'] == f"select:{'b' * 32}"


def test_ui_quick_review_updates_jump_next_unreviewed_button_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [], listeners: {},
        classList: {add() {}, remove() {}, toggle() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) {
          (this.listeners[type] ||= []).push(listener);
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      request = async () => ({reviewed_at: '2026-12-06', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      let cards = [];
      renderIssues = () => {
        cards = [issueCard(first), issueCard(second)];
        renderJumpNextUnreviewedButton();
      };
      const findButton = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findButton(child, key);
          if (found) return found;
        }
        return null;
      };
      const button = document.getElementById('jump-next-unreviewed');
      const snapshot = () => ({text: button.textContent, disabled: button.disabled});
      return (async () => {
        renderIssues();
        const initial = snapshot();
        const firstConfirm = findButton(cards[0], `quick-review:${first.id}:confirmed`);
        await firstConfirm.listeners.click[0]();
        const afterFirst = snapshot();
        const secondConfirm = findButton(cards[1], `quick-review:${second.id}:confirmed`);
        await secondConfirm.listeners.click[0]();
        const afterSecond = snapshot();
        return {initial, afterFirst, afterSecond, reviews: [...state.reviews.values()]};
      })();
    ''')
    assert result['initial'] == {'text': '下一待复核', 'disabled': False}
    assert result['afterFirst'] == {'text': '下一待复核', 'disabled': False}
    assert result['afterSecond'] == {'text': '无待复核', 'disabled': True}
    assert result['reviews'] == ['confirmed', 'confirmed']


def test_ui_quick_review_keeps_selection_then_jump_moves_highlight():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [], listeners: {},
        classList: {add() {}, remove() {}, toggle() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) {
          (this.listeners[type] ||= []).push(listener);
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.selectedIssue = first.id;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      request = async () => ({reviewed_at: '2026-12-06', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const collectFocusable = (node, output) => {
        if (!node || typeof node !== 'object') return;
        if (node.dataset?.focusKey) output.push(node);
        for (const child of node.children || []) collectFocusable(child, output);
      };
      const cardSelected = (card) => String(card.className).split(' ').includes('selected');
      const list = document.getElementById('issues-list');
      const jumpButton = document.getElementById('jump-next-unreviewed');
      jumpButton.addEventListener('click', () => jumpToNextUnreviewed());
      let cards = [];
      renderIssues = () => {
        cards = [issueCard(first), issueCard(second)];
        const focusable = [];
        cards.forEach((card) => collectFocusable(card, focusable));
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
        renderJumpNextUnreviewedButton();
      };
      const snapshot = () => ({
        firstSelected: cardSelected(cards[0]), secondSelected: cardSelected(cards[1]),
        selectedIssue: state.selectedIssue,
        activeFocusKey: document.activeElement?.dataset.focusKey || ''
      });
      return (async () => {
        renderIssues();
        const initial = snapshot();
        const firstConfirm = findFocus(cards[0], `quick-review:${first.id}:confirmed`);
        await firstConfirm.listeners.click[0]();
        const afterConfirm = snapshot();
        jumpButton.listeners.click[0]();
        const afterJump = snapshot();
        return {initial, afterConfirm, afterJump};
      })();
    ''')
    assert result['initial']['firstSelected'] is True
    assert result['initial']['secondSelected'] is False

    assert result['afterConfirm']['selectedIssue'] == 'b' * 32
    assert result['afterConfirm']['firstSelected'] is True
    assert result['afterConfirm']['secondSelected'] is False

    assert result['afterJump']['selectedIssue'] == 'c' * 32
    assert result['afterJump']['firstSelected'] is False
    assert result['afterJump']['secondSelected'] is True
    assert result['afterJump']['activeFocusKey'] == f"select:{'c' * 32}"


def test_ui_quick_review_syncs_queue_progress_and_jump_button():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [], listeners: {},
        classList: {add() {}, remove() {}, toggle() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) {
          (this.listeners[type] ||= []).push(listener);
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'flat';
      request = async () => ({reviewed_at: '2026-12-06', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      let cards = [];
      renderIssues = () => {
        cards = [issueCard(first), issueCard(second)];
        renderIssueQueueProgress();
      };
      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const button = document.getElementById('jump-next-unreviewed');
      const bar = document.getElementById('issue-queue-progress');
      const snapshot = () => ({
        label: document.getElementById('issue-queue-progress-label').textContent,
        percent: document.getElementById('issue-queue-progress-percent').textContent,
        valueNow: bar.getAttribute('aria-valuenow'),
        buttonText: button.textContent, buttonDisabled: button.disabled
      });
      return (async () => {
        renderIssues();
        const initial = snapshot();
        await findFocus(cards[0], `quick-review:${first.id}:confirmed`).listeners.click[0]();
        const afterFirst = snapshot();
        await findFocus(cards[1], `quick-review:${second.id}:confirmed`).listeners.click[0]();
        const afterSecond = snapshot();
        return {initial, afterFirst, afterSecond};
      })();
    ''')
    assert result['initial'] == {
        'label': '待复核 2 / 总数 2，已确认 0，误报 0',
        'percent': '0%', 'valueNow': '0',
        'buttonText': '下一待复核', 'buttonDisabled': False,
    }
    assert result['afterFirst'] == {
        'label': '待复核 1 / 总数 2，已确认 1，误报 0',
        'percent': '50%', 'valueNow': '50',
        'buttonText': '下一待复核', 'buttonDisabled': False,
    }
    assert result['afterSecond'] == {
        'label': '待复核 0 / 总数 2，已确认 2，误报 0',
        'percent': '100%', 'valueNow': '100',
        'buttonText': '无待复核', 'buttonDisabled': True,
    }


def test_ui_jump_next_unreviewed_cycles_filtered_issues_when_queue_toggle_on():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [], listeners: {},
        classList: {add() {}, remove() {}, toggle() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) {
          (this.listeners[type] ||= []).push(listener);
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title, reviewStatus) => ({id: id.repeat(32), title,
        severity: 'high', review_status: reviewStatus, category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b', 'unreviewed');
      const second = issue('c', 'Finding c', 'unreviewed');
      const confirmed = issue('d', 'Finding d', 'confirmed');
      state.ready = true;
      state.reviews = new Map([[confirmed.id, 'confirmed']]);
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [first, second, confirmed]};
      issues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'flat';
      loadReviewHistory = () => {};
      setUnreviewedOnly(true);
      const list = document.getElementById('issues-list');
      renderIssues = () => {
        const cards = visibleIssues().map((item) => issueCard(item));
        const focusable = [];
        const collect = (node) => {
          if (!node || typeof node !== 'object') return;
          if (node.dataset?.focusKey) focusable.push(node);
          for (const child of node.children || []) collect(child);
        };
        cards.forEach(collect);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
        renderJumpNextUnreviewedButton();
      };
      renderIssues();
      const visibleIds = visibleIssues().map((item) => item.id);
      const selected = [];
      for (let step = 0; step < 3; step += 1) {
        jumpToNextUnreviewed();
        selected.push(state.selectedIssue);
      }
      const button = document.getElementById('jump-next-unreviewed');
      return {visibleIds, selected, buttonText: button.textContent, buttonDisabled: button.disabled};
    ''')
    assert result['visibleIds'] == ['b' * 32, 'c' * 32]
    assert result['selected'] == ['b' * 32, 'c' * 32, 'b' * 32]
    assert result['buttonText'] == '下一待复核'
    assert result['buttonDisabled'] is False


def test_ui_jump_next_unreviewed_adds_skip_count_to_queue_status():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', type: '', title: '',
        placeholder: '', disabled: false, checked: false, hidden: false,
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false,
        dataset: {}, attrs: {}, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) {
          (this.listeners[type] ||= []).push(listener);
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => [first, second];
      visibleIssues = () => [first, second];
      isActive = () => false;
      issueGroupMode = () => 'flat';
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      renderIssues = () => {
        const focusable = [];
        [first, second].forEach((item) => {
          const card = issueCard(item);
          const collect = (node) => {
            if (!node || typeof node !== 'object') return;
            if (node.dataset?.focusKey) focusable.push(node);
            for (const child of node.children || []) collect(child);
          };
          collect(card);
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      };
      const jumpStatus = document.getElementById('issue-copy-status');
      const firstJump = jumpToNextUnreviewed();
      const afterFirst = {status: jumpStatus.textContent};
      const secondJump = jumpToNextUnreviewed();
      const afterSecond = {status: jumpStatus.textContent};
      setUnreviewedOnly(false);
      const thirdJump = jumpToNextUnreviewed();
      const afterReset = {status: jumpStatus.textContent};
      return {firstJump, secondJump, thirdJump, afterFirst, afterSecond, afterReset};
    ''')
    assert result['firstJump'] is True
    assert result['secondJump'] is True
    assert result['thirdJump'] is True
    assert result['afterFirst'] == {
        'status': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
    }
    assert '· 已跳过 1 条' in result['afterSecond']['status']
    assert '已跳过 2 条' not in result['afterReset']['status']
    assert '· 已跳过 1 条' in result['afterReset']['status']


def test_ui_jump_status_timer_clears_queue_status():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueGroupMode = () => 'flat';
      isActive = () => false;
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const queueStatus = document.getElementById('issue-queue-progress-status');
      const copyStatus = document.getElementById('issue-copy-status');
      jumpToNextUnreviewed();
      const before = {queue: queueStatus.textContent, copy: copyStatus.textContent};
      return new Promise((resolve) => {
        setTimeout(() => {
          resolve({before, after: {queue: queueStatus.textContent, copy: copyStatus.textContent}});
        }, 3100);
      });
    ''', real_timers=True)
    assert result['before']['queue'] == ''
    assert result['before']['copy'].startswith('已跳到：Finding b')
    assert result['after'] == {'queue': '', 'copy': ''}


def test_ui_jump_skip_count_accumulates_across_cycling_jumps():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false,
        classList: {toggle() {}, remove() {}, add() {}},
        append() {}, replaceChildren() {}, addEventListener() {},
        focus(options) { this.focused = true; this.focusOptions = options; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const focusable = [first, second].map((item) => {
        const target = makeElement('input');
        target.dataset.focusKey = `select:${item.id}`;
        return target;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      const jumpStatus = document.getElementById('issue-copy-status');
      const snapshots = [];
      for (let step = 0; step < 3; step += 1) {
        jumpToNextUnreviewed();
        snapshots.push({selectedIssue: state.selectedIssue, status: jumpStatus.textContent});
      }
      return {snapshots, visibleIds: visibleIssues().map((item) => item.id)};
    ''')
    assert result['visibleIds'] == ['b' * 32, 'c' * 32]
    assert [item['selectedIssue'] for item in result['snapshots']] == [
        'b' * 32, 'c' * 32, 'b' * 32,
    ]
    assert '已跳过' not in result['snapshots'][0]['status']
    assert '· 已跳过 1 条' in result['snapshots'][1]['status']
    assert '· 已跳过 2 条' in result['snapshots'][2]['status']


def test_ui_jump_skip_count_resets_on_severity_filter_change():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        indeterminate: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        contains(node) {
          if (!node || typeof node !== 'object') return false;
          if (node === this) return true;
          return this.children.some((child) => child.contains ? child.contains(node) : child === node);
        },
        querySelectorAll(selector) {
          if (selector !== '[data-focus-key]') return [];
          const output = [];
          const collect = (node) => {
            if (!node || typeof node !== 'object') return;
            if (node.dataset?.focusKey) output.push(node);
            for (const child of node.children || []) collect(child);
          };
          this.children.forEach(collect);
          return output;
        },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id, title, severity) => ({id: id.repeat(32), title, severity,
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b', 'high');
      const second = issue('c', 'Finding c', 'high');
      const third = issue('d', 'Finding d', 'medium');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.selectedIssues = new Set();
      state.expandedIssues = new Set();
      state.issueCollapsedGroups = new Set();
      state.selectedIssue = '';
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.issueGroupMode = 'flat';
      state.issueSort = 'risk';
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [first, second, third]};
      issues = () => state.audit.issues;
      issueFilters = () => ({severity: state.severity, review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      sortIssuesByMode = (list) => list;
      issueDisplayItems = () => visibleIssues();
      isActive = () => false;
      issueGroupMode = () => 'flat';
      issueSortMode = () => 'risk';
      issueLoadMoreDisabled = () => true;
      populateFindingFilters = () => {};
      renderIssuePaginationNav = () => {};
      issueReviewProgress = () => ({reviewed: 0, total: 3, percent: 0});
      renderSeverityReviewProgress = () => {};
      selectedVisibleIssueIds = () => [];
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      renderSeverityFilterCounts = () => {};
      saveIssueGroupState = () => {};
      saveIssueFilterState = () => {};
      loadReviewHistory = () => {};
      const jumpStatus = document.getElementById('issue-copy-status');
      renderIssues();
      jumpToNextUnreviewed();
      jumpToNextUnreviewed();
      const beforeFilter = {
        selectedIssue: state.selectedIssue,
        status: jumpStatus.textContent,
        visibleIds: visibleIssues().map((item) => item.id)
      };
      state.severity = 'medium';
      renderIssues();
      jumpToNextUnreviewed();
      const afterFilter = {
        selectedIssue: state.selectedIssue,
        status: jumpStatus.textContent,
        visibleIds: visibleIssues().map((item) => item.id)
      };
      return {beforeFilter, afterFilter};
    ''')
    assert result['beforeFilter']['selectedIssue'] == 'c' * 32
    assert '· 已跳过 1 条' in result['beforeFilter']['status']
    assert result['afterFilter']['visibleIds'] == ['d' * 32]
    assert result['afterFilter']['selectedIssue'] == 'd' * 32
    assert '已跳过' not in result['afterFilter']['status']


def test_ui_jump_skip_count_resets_on_audit_switch():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      const otherFirst = issue('e', 'Finding e');
      const otherSecond = issue('f', 'Finding f');
      state.ready = true;
      stopPolling = () => {};
      clearIssueFilterState = () => {};
      loadIssueGroupState = () => null;
      loadIssueFilterState = () => null;
      restoreIssueFilterState = () => {};
      resetPreview = () => {};
      alertIn = () => {};
      renderAudit = () => {};
      renderAuditReviewHistory = () => {};
      resetLogs = () => {};
      startLogPolling = () => {};
      isActive = () => false;
      schedulePoll = () => {};
      pollAudit = () => {};
      loadReviewSummary = () => {};
      issues = () => state.audit?.issues || [];
      visibleIssues = () => issues();
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      renderIssues = () => {
        const focusable = visibleIssues().map((item) => {
          const target = makeElement('input');
          target.dataset.focusKey = `select:${item.id}`;
          return target;
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      };
      const auditOne = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      const auditTwo = {audit_id: 'audit-2', status: 'completed', issues: [otherFirst, otherSecond]};
      const jumpStatus = document.getElementById('issue-copy-status');
      adoptAudit(auditOne);
      jumpToNextUnreviewed();
      jumpToNextUnreviewed();
      const beforeSwitch = {
        selectedIssue: state.selectedIssue,
        status: jumpStatus.textContent,
        auditId: state.audit.audit_id
      };
      adoptAudit(auditTwo);
      adoptAudit(auditOne);
      jumpToNextUnreviewed();
      const afterSwitch = {
        selectedIssue: state.selectedIssue,
        status: jumpStatus.textContent,
        auditId: state.audit.audit_id,
        visibleIds: visibleIssues().map((item) => item.id)
      };
      return {beforeSwitch, afterSwitch};
    ''')
    assert result['beforeSwitch']['auditId'] == 'audit-1'
    assert result['beforeSwitch']['selectedIssue'] == 'c' * 32
    assert '· 已跳过 1 条' in result['beforeSwitch']['status']

    assert result['afterSwitch']['auditId'] == 'audit-1'
    assert result['afterSwitch']['visibleIds'] == ['b' * 32, 'c' * 32]
    assert result['afterSwitch']['selectedIssue'] == 'b' * 32
    assert '已跳过' not in result['afterSwitch']['status']


def test_ui_jump_skip_count_is_not_persisted_with_filter_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const stored = {};
      globalThis.localStorage = {
        setItem(key, value) { stored[key] = value; },
        getItem(key) { return stored[key] ?? null; },
        removeItem(key) { delete stored[key]; }
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.selectedIssues = new Set();
      state.selectedIssue = '';
      state.severity = 'all';
      state.unreviewedOnly = false;
      state.groupSummaryText = '';
      state.issueGroupMode = 'flat';
      state.issueSort = 'risk';
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      combinedIssueSearchValue = () => '';
      issueGroupMode = () => 'flat';
      issueSortMode = () => 'risk';
      isActive = () => false;
      const list = document.getElementById('issues-list');
      renderIssues = () => {
        const focusable = visibleIssues().map((item) => {
          const target = makeElement('input');
          target.dataset.focusKey = `select:${item.id}`;
          return target;
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      };
      jumpToNextUnreviewed();
      jumpToNextUnreviewed();
      const jumpStatus = document.getElementById('issue-copy-status');
      saveIssueFilterState();
      const key = issueFilterStateKey('audit-1');
      const saved = JSON.parse(stored[key]);
      return {
        key,
        status: jumpStatus.textContent,
        selectedIssue: state.selectedIssue,
        hasJumpSkipCount: Object.prototype.hasOwnProperty.call(saved, 'jumpSkipCount'),
        hasSelectedIssue: Object.prototype.hasOwnProperty.call(saved, 'selectedIssue'),
        severity: saved.severity,
        unreviewedOnly: saved.unreviewedOnly
      };
    ''')
    assert result['key'] == 'localguard.issueFilterState.v1:audit-1'
    assert '· 已跳过 1 条' in result['status']
    assert result['selectedIssue'] == 'c' * 32
    assert result['hasJumpSkipCount'] is False
    assert result['hasSelectedIssue'] is False
    assert result['severity'] == 'all'
    assert result['unreviewedOnly'] is False


def test_ui_jump_skip_count_updates_immediately_without_timer_clear():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const focusable = [first, second].map((item) => {
        const target = makeElement('input');
        target.dataset.focusKey = `select:${item.id}`;
        return target;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      renderIssues = () => {};
      const jumpStatus = document.getElementById('issue-copy-status');
      const statuses = [];
      for (let step = 0; step < 3; step += 1) {
        jumpToNextUnreviewed();
        statuses.push(jumpStatus.textContent);
      }
      return {statuses, finalStatus: jumpStatus.textContent};
    ''', real_timers=True)
    assert '已跳过' not in result['statuses'][0]
    assert '· 已跳过 1 条' in result['statuses'][1]
    assert '· 已跳过 2 条' in result['statuses'][2]
    assert result['finalStatus'] == result['statuses'][2]


def test_ui_jump_status_uses_latest_full_message_without_concatenation():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const focusable = [first, second].map((item) => {
        const target = makeElement('input');
        target.dataset.focusKey = `select:${item.id}`;
        return target;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      renderIssues = () => {};
      const jumpStatus = document.getElementById('issue-copy-status');
      for (let step = 0; step < 3; step += 1) jumpToNextUnreviewed();
      const statusText = jumpStatus.textContent;
      return {
        text: statusText,
        jumpPrefixCount: (statusText.match(/已跳到：/g) || []).length,
        findingCount: (statusText.match(/Finding /g) || []).length,
        selectedIssue: state.selectedIssue
      };
    ''')
    assert result['selectedIssue'] == 'b' * 32
    assert result['text'] == '已跳到：Finding b（src/b.py:11）· 待复核 · 高危 · 已跳过 2 条'
    assert result['jumpPrefixCount'] == 1
    assert result['findingCount'] == 1


def test_ui_jump_status_does_not_duplicate_live_regions():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        classList: {toggle() {}, remove() {}, add() {}},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, title) => ({id: id.repeat(32), title, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b', 'Finding b');
      const second = issue('c', 'Finding c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const focusable = [first, second].map((item) => {
        const target = makeElement('input');
        target.dataset.focusKey = `select:${item.id}`;
        return target;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusable : [];
      renderIssues = () => {};
      for (let step = 0; step < 3; step += 1) jumpToNextUnreviewed();
      const copyStatus = document.getElementById('issue-copy-status');
      const queueStatus = document.getElementById('issue-queue-progress-status');
      return {
        copyText: copyStatus.textContent,
        queueText: queueStatus.textContent,
        announcementText: document.getElementById('announcement').textContent
      };
    ''')
    assert result['copyText'] == '已跳到：Finding b（src/b.py:11）· 待复核 · 高危 · 已跳过 2 条'
    assert result['queueText'] == ''
    assert result['announcementText'] == ''


def test_ui_jump_status_is_visually_hidden_until_timer_clears():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const classes = new Set();
        return {
          tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
          dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
          classList: {
            toggle(name, force) {
              const shouldAdd = force === undefined ? !classes.has(name) : force === true;
              if (shouldAdd) classes.add(name);
              else classes.delete(name);
            },
            add(name) { classes.add(name); },
            remove(name) { classes.delete(name); },
            contains(name) { return classes.has(name); }
          },
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children; },
          addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
          focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
          scrollIntoView(options) { this.scrollOptions = options; },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; }
        };
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => {};
      jumpToNextUnreviewed();
      const status = document.getElementById('issue-copy-status');
      const before = {
        text: status.textContent,
        visuallyHidden: status.classList.contains('visually-hidden')
      };
      return new Promise((resolve) => {
        setTimeout(() => {
          resolve({
            before,
            after: {
              text: status.textContent,
              visuallyHidden: status.classList.contains('visually-hidden')
            }
          });
        }, 3100);
      });
    ''', real_timers=True)
    assert result['before'] == {
        'text': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
        'visuallyHidden': True,
    }
    assert result['after'] == {'text': '', 'visuallyHidden': False}


def test_ui_copy_status_overrides_jump_visually_hidden_state():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => {
        const classes = new Set();
        return {
          tag, id: '', className: '', textContent: '', value: '', hidden: false, disabled: false,
          dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
          classList: {
            toggle(name, force) {
              const shouldAdd = force === undefined ? !classes.has(name) : force === true;
              if (shouldAdd) classes.add(name);
              else classes.delete(name);
            },
            add(name) { classes.add(name); },
            remove(name) { classes.delete(name); },
            contains(name) { return classes.has(name); }
          },
          append(...children) { this.children.push(...children); },
          replaceChildren(...children) { this.children = children; },
          addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
          focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
          scrollIntoView(options) { this.scrollOptions = options; },
          setAttribute(name, value) { this.attrs[name] = String(value); },
          getAttribute(name) { return this.attrs[name]; }
        };
      };
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => {};
      const status = document.getElementById('issue-copy-status');
      jumpToNextUnreviewed();
      const afterJump = {
        text: status.textContent,
        visuallyHidden: status.classList.contains('visually-hidden')
      };
      setIssueCopyStatus('已复制');
      const afterCopy = {
        text: status.textContent,
        visuallyHidden: status.classList.contains('visually-hidden')
      };
      return {afterJump, afterCopy};
    ''')
    assert result['afterJump'] == {
        'text': '已跳到：Finding b（src/b.py:11）· 待复核 · 高危',
        'visuallyHidden': True,
    }
    assert result['afterCopy'] == {'text': '已复制', 'visuallyHidden': False}


def test_ui_jump_shortcut_guard_is_independent_of_button_focus():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '', panel = false) => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest(selector) { return panel && selector === '.findings-panel' ? this : null; },
        focus() { this.focused = true; globalThis.document.activeElement = this; },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const panel = makeElement('div', true);
      const button = makeElement('button', true);
      button.id = 'jump-next-unreviewed';
      elements[button.id] = button;
      const list = document.getElementById('issues-list');
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const pending = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      renderIssues = () => {};
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      const event = () => ({ctrlKey: true, shiftKey: true, altKey: false, metaKey: false,
        key: 'N', preventDefault() { this.prevented = true; }});
      renderJumpNextUnreviewedButton();
      document.activeElement = panel;
      const enabledState = {disabled: button.disabled, activeIsButton: document.activeElement === button};
      const enabledEvent = event();
      const enabledHandled = handleJumpNextUnreviewedShortcut(enabledEvent);
      document.activeElement = button;
      const focusState = {
        disabled: button.disabled,
        activeIsButton: document.activeElement === button,
        jumpTargetable: issuePanelKeyboardTarget()
      };
      state.audit.issues = [];
      renderJumpNextUnreviewedButton();
      document.activeElement = panel;
      const disabledState = {disabled: button.disabled, activeIsButton: document.activeElement === button};
      const disabledEvent = event();
      const disabledHandled = handleJumpNextUnreviewedShortcut(disabledEvent);
      return {
        enabledState,
        enabledHandled,
        enabledPrevented: Boolean(enabledEvent.prevented),
        enabledSelected: state.selectedIssue,
        focusState,
        disabledState,
        disabledHandled,
        disabledPrevented: Boolean(disabledEvent.prevented)
      };
    ''')
    assert result['enabledState'] == {'disabled': False, 'activeIsButton': False}
    assert result['enabledHandled'] is True
    assert result['enabledPrevented'] is True
    assert result['enabledSelected'] == 'b' * 32
    assert result['focusState'] == {'disabled': False, 'activeIsButton': True, 'jumpTargetable': True}

    assert result['disabledState'] == {'disabled': True, 'activeIsButton': False}
    assert result['disabledHandled'] is False
    assert result['disabledPrevented'] is False


def test_ui_jump_button_disabled_state_has_native_aria_semantics():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus() { globalThis.document.activeElement = this; },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const button = document.getElementById('jump-next-unreviewed');
      renderJumpNextUnreviewedButton();
      const enabled = {
        text: button.textContent,
        disabled: button.disabled,
        ariaDisabled: Object.prototype.hasOwnProperty.call(button.attrs, 'aria-disabled')
      };
      state.audit.issues = [];
      renderJumpNextUnreviewedButton();
      const disabled = {
        text: button.textContent,
        disabled: button.disabled,
        ariaDisabled: Object.prototype.hasOwnProperty.call(button.attrs, 'aria-disabled')
      };
      return {enabled, disabled};
    ''')
    assert result['enabled'] == {'text': '下一待复核', 'disabled': False, 'ariaDisabled': False}
    assert result['disabled'] == {'text': '无待复核', 'disabled': True, 'ariaDisabled': False}


def test_ui_jump_button_keeps_title_when_disabled():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus() { globalThis.document.activeElement = this; },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      button.textContent = '下一待复核';
      button.setAttribute('title', '跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）');
      button.disabled = true;
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      state.audit.issues = [];
      renderJumpNextUnreviewedButton();
      const disabled = {
        text: button.textContent,
        disabled: button.disabled,
        title: button.getAttribute('title')
      };
      state.audit.issues = [pending];
      renderJumpNextUnreviewedButton();
      const enabled = {
        text: button.textContent,
        disabled: button.disabled,
        title: button.getAttribute('title')
      };
      return {disabled, enabled};
    ''')
    expected_title = '跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）'
    assert result['disabled'] == {
        'text': '无待复核',
        'disabled': True,
        'title': expected_title,
    }
    assert result['enabled'] == {
        'text': '下一待复核',
        'disabled': False,
        'title': expected_title,
    }


def test_ui_jump_button_disabled_visual_style_matches_global_rule():
    css = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'style.css').read_text(encoding='utf-8')
    disabled_rule = next(line for line in css.splitlines() if 'button:disabled' in line)
    assert 'cursor: not-allowed' in disabled_rule
    assert 'opacity: .38' in disabled_rule
    assert '#jump-next-unreviewed:disabled' not in css

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus() { globalThis.document.activeElement = this; },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: []};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      renderJumpNextUnreviewedButton();
      return {disabled: button.disabled, text: button.textContent};
    ''')
    assert result == {'disabled': True, 'text': '无待复核'}


def test_ui_jump_button_enabled_state_exposes_shortcut_metadata_and_focus():
    html = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'index.html').read_text(encoding='utf-8')
    button_line = next(line for line in html.splitlines() if 'id="jump-next-unreviewed"' in line)
    assert 'aria-keyshortcuts="Ctrl+Shift+N"' in button_line
    assert 'title="跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）"' in button_line

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus() { this.focused = true; globalThis.document.activeElement = this; },
        scrollIntoView() {},
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      button.setAttribute('aria-keyshortcuts', 'Ctrl+Shift+N');
      button.setAttribute('title', '跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）');
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      renderJumpNextUnreviewedButton();
      button.focus();
      return {
        text: button.textContent,
        disabled: button.disabled,
        ariaKeyshortcuts: button.getAttribute('aria-keyshortcuts'),
        title: button.getAttribute('title'),
        focused: button.focused,
        activeIsButton: document.activeElement === button
      };
    ''')
    assert result == {
        'text': '下一待复核',
        'disabled': False,
        'ariaKeyshortcuts': 'Ctrl+Shift+N',
        'title': '跳到当前可见问题中的下一条待复核（Ctrl+Shift+N）',
        'focused': True,
        'activeIsButton': True,
    }


def test_ui_jump_button_native_click_completes_keyboard_activation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')
    assert "$('jump-next-unreviewed').addEventListener('click', () => jumpToNextUnreviewed());" in app_js

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      button.addEventListener('click', () => jumpToNextUnreviewed());
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderJumpNextUnreviewedButton();
      document.activeElement = button;
      const click = {type: 'click', key: 'Enter', currentTarget: button};
      button.listeners.click[0](click);
      return {
        buttonDisabled: button.disabled,
        selectedIssue: state.selectedIssue,
        targetFocused: target.focused,
        activeIsTarget: document.activeElement === target
      };
    ''')
    assert result == {
        'buttonDisabled': False,
        'selectedIssue': 'b' * 32,
        'targetFocused': True,
        'activeIsTarget': True,
    }


def test_ui_jump_button_space_click_matches_enter_activation():
    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      button.addEventListener('click', () => jumpToNextUnreviewed());
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      renderIssues = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderJumpNextUnreviewedButton();
      document.activeElement = button;
      const click = {type: 'click', key: 'Space', currentTarget: button};
      button.listeners.click[0](click);
      return {
        buttonDisabled: button.disabled,
        selectedIssue: state.selectedIssue,
        targetFocused: target.focused,
        activeIsTarget: document.activeElement === target
      };
    ''')
    assert result == {
        'buttonDisabled': False,
        'selectedIssue': 'b' * 32,
        'targetFocused': True,
        'activeIsTarget': True,
    }


def test_ui_jump_button_focus_moves_to_target_and_refreshes_button_state():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')
    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    assert 'renderJumpNextUnreviewedButton();' in app_js[render_start:render_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, dataset: {}, attrs: {}, options: [], focused: false,
        children: [], listeners: {}, isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const button = document.getElementById('jump-next-unreviewed');
      button.addEventListener('click', () => jumpToNextUnreviewed());
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${first.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => { renderJumpNextUnreviewedButton(); };
      renderJumpNextUnreviewedButton();
      document.activeElement = button;
      button.listeners.click[0]({type: 'click', key: 'Enter', currentTarget: button});
      return {
        selectedIssue: state.selectedIssue,
        activeIsButton: document.activeElement === button,
        activeIsTarget: document.activeElement === target,
        targetFocused: Boolean(target.focused),
        buttonText: button.textContent,
        buttonDisabled: button.disabled
      };
    ''')
    assert result == {
        'selectedIssue': 'b' * 32,
        'activeIsButton': False,
        'activeIsTarget': True,
        'targetFocused': True,
        'buttonText': '下一待复核',
        'buttonDisabled': False,
    }


def test_ui_jump_does_not_mutate_batch_selection():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'state.selectedIssue = id;' in jump_body
    assert 'selectedIssues' not in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, type: '', title: '',
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.batchReviewing = false;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => {};
      jumpToNextUnreviewed();
      const card = issueCard(pending);
      const select = card.children[0].children.find((child) => child.className === 'issue-select');
      return {
        selectedIssue: state.selectedIssue,
        selectedIssuesSize: state.selectedIssues.size,
        selectChecked: select.checked,
        selectType: select.type,
        selectLabel: select.getAttribute('aria-label')
      };
    ''')
    assert result == {
        'selectedIssue': 'b' * 32,
        'selectedIssuesSize': 0,
        'selectChecked': False,
        'selectType': 'checkbox',
        'selectLabel': '选择问题：Finding b',
    }


def test_ui_jump_card_highlight_is_separate_from_batch_selection():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.checked = state.selectedIssues.has(id);' in card_body

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'state.selectedIssue = id;' in jump_body
    assert 'selectedIssues' not in jump_body
    assert 'select-all' not in jump_body
    assert 'selectAll' not in jump_body

    controls_start = app_js.index('function updateControls(')
    controls_end = app_js.index('\n  function ', controls_start + 1)
    controls_body = app_js[controls_start:controls_end]
    select_all_line = next(line for line in controls_body.splitlines() if "$('select-all-issues').disabled" in line)
    assert 'selectedIssue' not in select_all_line

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    select_all_block = render_body[render_body.index("const selectAll = $('select-all-issues');"):]
    select_all_block = select_all_block[:select_all_block.index('\n    }')]
    assert 'state.visibleIssueIds' in select_all_block
    assert 'state.selectedIssues' in select_all_block
    assert 'selectedIssue' not in select_all_block.replace('selectedIssues', '')

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.batchReviewing = false;
      state.visibleIssueIds = [pending.id];
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';

      const selectAll = document.getElementById('select-all-issues');
      const recomputeSelectAll = () => {
        const ids = state.visibleIssueIds || [];
        const selectedVisible = ids.filter((id) => state.selectedIssues.has(id)).length;
        selectAll.checked = ids.length > 0 && selectedVisible === ids.length;
        selectAll.indeterminate = selectedVisible > 0 && selectedVisible < ids.length;
        selectAll.disabled = !state.ready || isActive() || state.batchReviewing || !ids.length;
      };
      const snapshot = () => ({disabled: selectAll.disabled, checked: selectAll.checked, indeterminate: selectAll.indeterminate});

      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => { recomputeSelectAll(); };

      recomputeSelectAll();
      const before = snapshot();
      jumpToNextUnreviewed();
      const after = snapshot();
      const card = issueCard(pending);
      const select = card.children[0].children.find((child) => child.className === 'issue-select');
      return {
        before, after,
        cardHasSelected: card.className.split(' ').includes('selected'),
        selectChecked: select.checked,
        selectedIssue: state.selectedIssue,
        selectedIssuesSize: state.selectedIssues.size
      };
    ''')
    assert result == {
        'before': {'disabled': False, 'checked': False, 'indeterminate': False},
        'after': {'disabled': False, 'checked': False, 'indeterminate': False},
        'cardHasSelected': True,
        'selectChecked': False,
        'selectedIssue': 'b' * 32,
        'selectedIssuesSize': 0,
    }


def test_ui_jump_card_highlight_and_focused_control_share_issue():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.dataset.focusKey = `select:${id}`;' in card_body

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'state.selectedIssue = id;' in jump_body
    assert 'const focusKey = `select:${id}`;' in jump_body
    assert 'focusIssueByKey(focusKey)' in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.batchReviewing = false;
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';

      const cards = {};
      let focusables = [];
      const list = document.getElementById('issues-list');
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      renderIssues = () => {
        focusables = [];
        for (const item of [first, second]) {
          const card = issueCard(item);
          cards[item.id] = card;
          const select = card.children[0].children.find((child) => child.className === 'issue-select');
          focusables.push(select);
        }
      };

      jumpToNextUnreviewed();
      const targetCard = cards[first.id];
      const otherCard = cards[second.id];
      const targetSelect = focusables.find((item) => item.dataset.focusKey === `select:${first.id}`);
      return {
        selectedIssue: state.selectedIssue,
        targetHasSelected: targetCard.className.split(' ').includes('selected'),
        otherHasSelected: otherCard.className.split(' ').includes('selected'),
        targetFocusKey: targetSelect.dataset.focusKey,
        activeIsTargetSelect: document.activeElement === targetSelect,
        targetSelectFocused: Boolean(targetSelect.focused)
      };
    ''')
    assert result == {
        'selectedIssue': 'b' * 32,
        'targetHasSelected': True,
        'otherHasSelected': False,
        'targetFocusKey': 'select:' + 'b' * 32,
        'activeIsTargetSelect': True,
        'targetSelectFocused': True,
    }


def test_ui_jump_selection_cursor_is_not_persisted():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    save_start = app_js.index('function saveIssueFilterState(')
    save_end = app_js.index('\n  function ', save_start + 1)
    save_body = app_js[save_start:save_end]
    assert 'selectedIssue' not in save_body

    load_start = app_js.index('function loadIssueFilterState(')
    load_end = app_js.index('\n  function ', load_start + 1)
    load_body = app_js[load_start:load_end]
    assert 'selectedIssue' not in load_body

    restore_start = app_js.index('function restoreIssueFilterState(')
    restore_end = app_js.index('\n  function ', restore_start + 1)
    restore_body = app_js[restore_start:restore_end]
    assert 'state.selectedIssue' not in restore_body

    result = run_ui('''
      const store = new Map();
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        isContentEditable: false, scrollTop: 0,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id === 'rule-filter' ? 'INPUT' : '');
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const pending = {id: 'b'.repeat(32), title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.batchReviewing = false;
      state.severity = 'all';
      state.groupSummaryText = '';
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      populateFindingFilters([pending]);

      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${pending.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      renderIssues = () => {};

      jumpToNextUnreviewed();
      const cursorAfterJump = state.selectedIssue;
      const highlightBeforeRefresh = issueCard(pending).className.split(' ').includes('selected');

      saveIssueFilterState();
      const persisted = JSON.parse(localStorage.getItem(issueFilterStateKey('audit-1')));

      // 刷新语义：读取持久化筛选并重置会话游标（loadAudit 的行为）
      const restored = loadIssueFilterState('audit-1');
      state.selectedIssue = '';
      const highlightAfterRefresh = issueCard(pending).className.split(' ').includes('selected');

      return {
        cursorAfterJump,
        highlightBeforeRefresh,
        highlightAfterRefresh,
        persistedKeys: Object.keys(persisted).sort(),
        restoredKeys: Object.keys(restored).sort(),
        persistedHasCursor: 'selectedIssue' in persisted,
        restoredHasCursor: 'selectedIssue' in restored
      };
    ''')
    filter_keys = ['groupSummary', 'mode', 'review', 'rule_id', 'scanner', 'search',
                   'severity', 'sort', 'triage', 'unreviewedOnly']
    assert result['cursorAfterJump'] == 'b' * 32
    assert result['highlightBeforeRefresh'] is True
    assert result['highlightAfterRefresh'] is False
    assert sorted(filter_keys) == result['persistedKeys']
    assert sorted(filter_keys) == result['restoredKeys']
    assert result['persistedHasCursor'] is False
    assert result['restoredHasCursor'] is False


def test_ui_jump_highlight_coexists_with_quick_review_button():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'button.dataset.focusKey = `quick-review:${id}:${decision}`;' in card_body
    assert "reviewIssue(id, decision)" in card_body

    review_start = app_js.index('async function reviewIssue(')
    review_end = app_js.index('\n  function ', review_start + 1)
    review_body = app_js[review_start:review_end]
    assert 'state.reviews.set(issueId, decision);' in review_body
    assert 'renderIssues();' in review_body
    assert 'state.selectedIssue' not in review_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'flat';
      request = async () => ({reviewed_at: '2026-12-06', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${first.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];
      let cards = [];
      renderIssues = () => { cards = [issueCard(first), issueCard(second)]; };

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const hasSelected = (card) => String(card.className).split(' ').includes('selected');

      return (async () => {
        jumpToNextUnreviewed();
        const beforeCard = cards.find((card) => hasSelected(card));
        const beforeConfirm = findFocus(beforeCard, `quick-review:${first.id}:confirmed`);
        const before = {
          cursor: state.selectedIssue,
          highlightedCount: cards.filter(hasSelected).length,
          hasConfirmButton: Boolean(beforeConfirm),
          confirmDisabled: beforeConfirm.disabled,
          reviewSize: state.reviews.size
        };
        await beforeConfirm.listeners.click[0]();
        const afterCard = cards.find((card) => hasSelected(card));
        const after = {
          cursor: state.selectedIssue,
          highlightedCount: cards.filter(hasSelected).length,
          review: state.reviews.get(first.id),
          reviewSize: state.reviews.size,
          confirmDisabled: findFocus(afterCard, `quick-review:${first.id}:confirmed`).disabled
        };
        return {before, after};
      })();
    ''')
    assert result['before'] == {
        'cursor': 'b' * 32,
        'highlightedCount': 1,
        'hasConfirmButton': True,
        'confirmDisabled': False,
        'reviewSize': 0,
    }
    assert result['after'] == {
        'cursor': 'b' * 32,
        'highlightedCount': 1,
        'review': 'confirmed',
        'reviewSize': 1,
        'confirmDisabled': True,
    }


def test_ui_jump_expands_group_and_renders_quick_review_in_highlighted_card():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    expand_start = app_js.index('function ensureIssueGroupExpanded(')
    expand_end = app_js.index('\n  function ', expand_start + 1)
    expand_body = app_js[expand_start:expand_end]
    assert "if (mode === 'flat') return false;" in expand_body
    assert 'groupIssuesBy([issue], mode)[0]' in expand_body
    assert 'state.issueCollapsedGroups.delete(issueGroupKey(mode, group.name))' in expand_body

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert jump_body.index('ensureIssueGroupExpanded(issue);') < jump_body.index('state.selectedIssue = id;')

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    collapsed_marker = 'if (!isIssueGroupCollapsed(key)) {'
    assert collapsed_marker in render_body
    assert render_body.index('issueCard(issue, positionLabels.get(issue.id))') > render_body.index(collapsed_marker)

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'button.dataset.focusKey = `quick-review:${id}:${decision}`;' in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'file';
      // 模拟真实 renderIssues 的分组渲染分支：折叠组不渲染 issueCard
      let cards = [];
      renderIssues = () => {
        cards = [];
        groupIssuesBy(state.audit.issues, 'file').forEach((group) => {
          const key = issueGroupKey('file', group.name);
          if (!isIssueGroupCollapsed(key)) {
            group.items.forEach((item) => cards.push(issueCard(item, '')));
          }
        });
      };
      request = async () => ({reviewed_at: '2026-12-06', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${first.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const cardByKey = (key) => cards.find((card) => findFocus(card, key));
      const hasSelected = (card) => Boolean(card) && String(card.className).split(' ').includes('selected');

      return (async () => {
        renderIssues();
        const before = {
          collapsed: state.issueCollapsedGroups.has('file:src/b.py'),
          hasTargetCard: Boolean(cardByKey(`select:${first.id}`))
        };
        jumpToNextUnreviewed();
        const targetCard = cardByKey(`select:${first.id}`);
        const confirm = findFocus(targetCard, `quick-review:${first.id}:confirmed`);
        const after = {
          collapsed: state.issueCollapsedGroups.has('file:src/b.py'),
          cursor: state.selectedIssue,
          targetHasSelected: hasSelected(targetCard),
          otherHasSelected: hasSelected(cardByKey(`select:${second.id}`)),
          hasConfirmButton: Boolean(confirm),
          confirmDisabled: confirm.disabled
        };
        await confirm.listeners.click[0]();
        const afterReview = {
          review: state.reviews.get(first.id),
          targetHasSelected: hasSelected(cardByKey(`select:${first.id}`)),
          otherHasSelected: hasSelected(cardByKey(`select:${second.id}`))
        };
        return {before, after, afterReview};
      })();
    ''')
    assert result['before'] == {
        'collapsed': True,
        'hasTargetCard': False,
    }
    assert result['after'] == {
        'collapsed': False,
        'cursor': 'b' * 32,
        'targetHasSelected': True,
        'otherHasSelected': False,
        'hasConfirmButton': True,
        'confirmDisabled': False,
    }
    assert result['afterReview'] == {
        'review': 'confirmed',
        'targetHasSelected': True,
        'otherHasSelected': False,
    }


def test_ui_jump_selected_card_coexists_with_group_toggle_row():
    static_dir = Path(__file__).resolve().parents[1] / 'localguard' / 'static'
    app_js = (static_dir / 'app.js').read_text(encoding='utf-8')
    style_css = (static_dir / 'style.css').read_text(encoding='utf-8')

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert "node('button', 'button text-button issue-group-toggle'," in render_body
    assert 'issueGroupLabel(group.name, group.items)' in render_body
    assert 'toggle.dataset.focusKey = `issue-group:${key}`;' in render_body
    assert "toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));" in render_body

    label_start = app_js.index('function issueGroupLabel(')
    label_end = app_js.index('\n  function ', label_start + 1)
    assert '`${name} ·' in app_js[label_start:label_end]

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    assert "state.selectedIssue === id ? ' selected' : ''" in app_js[card_start:card_end]

    assert '.issue-group-toggle { font-weight: 600; }' in style_css
    selected_start = style_css.index('.issue-card.selected {')
    selected_end = style_css.index('}', selected_start)
    assert 'box-shadow' in style_css[selected_start:selected_end]
    assert '.issue-group-toggle.selected' not in style_css

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'file';
      // 复刻 renderIssues 分组渲染分支：toggle 用真实 node/issueGroupLabel 构造
      let sections = [];
      renderIssues = () => {
        sections = [];
        groupIssuesBy(state.audit.issues, 'file').forEach((group) => {
          const key = issueGroupKey('file', group.name);
          const section = makeElement('section');
          const toggle = node('button', 'button text-button issue-group-toggle',
            issueGroupLabel(group.name, group.items));
          toggle.dataset.focusKey = `issue-group:${key}`;
          toggle.dataset.issueGroupKey = key;
          toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));
          section.append(toggle);
          if (!isIssueGroupCollapsed(key)) {
            group.items.forEach((item) => section.append(issueCard(item, '')));
          }
          sections.push({key, toggle, section});
        });
      };
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const target = makeElement('input');
      target.dataset.focusKey = `select:${first.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [target] : [];

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const hasSelected = (card) => Boolean(card) && String(card.className).split(' ').includes('selected');
      const cardOf = (key) => {
        for (const entry of sections) {
          for (const child of entry.section.children || []) {
            if (findFocus(child, key)) return {entry, card: child};
          }
        }
        return null;
      };
      const toggleOf = (key) => sections.find((entry) => entry.key === key)?.toggle;

      return (() => {
        renderIssues();
        const beforeToggle = toggleOf('file:src/b.py');
        const before = {
          collapsed: state.issueCollapsedGroups.has('file:src/b.py'),
          toggleExpanded: beforeToggle.attrs['aria-expanded'],
          hasTargetCard: Boolean(cardOf(`select:${first.id}`))
        };
        jumpToNextUnreviewed();
        const found = cardOf(`select:${first.id}`);
        const toggle = toggleOf('file:src/b.py');
        const after = {
          cursor: state.selectedIssue,
          targetHasSelected: hasSelected(found.card),
          targetGroupKey: found.entry.key,
          toggleExists: Boolean(toggle),
          toggleHasToggleClass: String(toggle.className).split(' ').includes('issue-group-toggle'),
          toggleHasSelected: hasSelected(toggle),
          toggleTextHasGroupName: String(toggle.textContent).includes('src/b.py'),
          toggleExpanded: toggle.attrs['aria-expanded']
        };
        return {before, after};
      })();
    ''')
    assert result['before'] == {
        'collapsed': True,
        'toggleExpanded': 'false',
        'hasTargetCard': False,
    }
    assert result['after'] == {
        'cursor': 'b' * 32,
        'targetHasSelected': True,
        'targetGroupKey': 'file:src/b.py',
        'toggleExists': True,
        'toggleHasToggleClass': True,
        'toggleHasSelected': False,
        'toggleTextHasGroupName': True,
        'toggleExpanded': 'true',
    }


def test_ui_jump_focus_skips_group_toggle_row_in_group_mode():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    focus_start = app_js.index('function focusIssueByKey(')
    focus_end = app_js.index('\n  function ', focus_start + 1)
    focus_body = app_js[focus_start:focus_end]
    assert '.find((item) => item.dataset.focusKey === focusKey);' in focus_body

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert 'toggle.dataset.focusKey = `issue-group:${key}`;' in render_body
    assert "toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));" in render_body

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert jump_body.index('renderIssues();') < jump_body.index('const focusKey = `select:${id}`;')
    assert 'focusIssueByKey(focusKey)' in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        dataset: {}, attrs: {}, options: [], focused: false, children: [], listeners: {},
        isContentEditable: false,
        classList: {toggle() {}, remove() {}, add() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'file';
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};

      let focusables = [];
      const toggles = {};
      const cards = {};
      const list = document.getElementById('issues-list');
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      // 模拟真实 renderIssues：构造分组标题行 + 展开组内卡片，并做焦点恢复
      renderIssues = () => {
        const prevFocusKey = globalThis.document.activeElement?.dataset?.focusKey;
        focusables = [];
        const group = groupIssuesBy(state.audit.issues, 'file').find((g) => g.name === 'src/b.py');
        const key = issueGroupKey('file', group.name);
        const toggle = makeElement('button');
        toggle.dataset.focusKey = `issue-group:${key}`;
        toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));
        focusables.push(toggle);
        toggles[key] = toggle;
        if (!isIssueGroupCollapsed(key)) {
          const card = issueCard(first);
          cards[first.id] = card;
          const select = card.children[0].children.find((c) => c.className === 'issue-select');
          focusables.push(select);
        }
        if (prevFocusKey) {
          const restored = focusables.find((item) => item.dataset.focusKey === prevFocusKey);
          if (restored) restored.focus({ preventScroll: true });
        }
      };

      renderIssues();
      const toggleKey = 'issue-group:file:src/b.py';
      toggles['file:src/b.py'].focus();
      const before = {
        activeFocusKey: globalThis.document.activeElement.dataset.focusKey,
        toggleExpanded: toggles['file:src/b.py'].getAttribute('aria-expanded')
      };
      jumpToNextUnreviewed();
      const active = globalThis.document.activeElement;
      const after = {
        activeFocusKey: active.dataset.focusKey,
        isToggle: active.dataset.focusKey === toggleKey,
        toggleExpanded: toggles['file:src/b.py'].getAttribute('aria-expanded'),
        targetHasSelected: cards[first.id].className.split(' ').includes('selected')
      };
      return {before, after};
    ''')
    assert result['before'] == {
        'activeFocusKey': 'issue-group:file:src/b.py',
        'toggleExpanded': 'false',
    }
    assert result['after'] == {
        'activeFocusKey': 'select:' + 'b' * 32,
        'isToggle': False,
        'toggleExpanded': 'true',
        'targetHasSelected': True,
    }


def test_ui_jump_next_unreviewed_adapts_review_status_group():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    group_start = app_js.index('function groupIssuesBy(')
    group_end = app_js.index('\n  function ', group_start + 1)
    group_body = app_js[group_start:group_end]
    assert "mode === 'review_status' ? issueReviewStatusGroup(issue)" in group_body
    assert "const statusOrder = ['未复核', '已确认', '误报'];" in group_body

    status_start = app_js.index('function issueReviewStatusGroup(')
    status_end = app_js.index('\n  function ', status_start + 1)
    status_body = app_js[status_start:status_end]
    assert "=== 'confirmed' ? '已确认'" in status_body
    assert "=== 'false_positive' ? '误报' : '未复核'" in status_body

    expand_start = app_js.index('function ensureIssueGroupExpanded(')
    expand_end = app_js.index('\n  function ', expand_start + 1)
    expand_body = app_js[expand_start:expand_end]
    assert 'const mode = issueGroupMode();' in expand_body
    assert 'groupIssuesBy([issue], mode)[0]' in expand_body
    assert 'state.issueCollapsedGroups.delete(issueGroupKey(mode, group.name))' in expand_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, review) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', review_status: review, category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b', 'unreviewed');
      const confirmed = issue('c', 'confirmed');
      const falsePositive = issue('d', 'false_positive');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'review_status';
      state.issueCollapsedGroups = new Set(['review_status:未复核', 'review_status:已确认']);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [target, confirmed, falsePositive]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'review_status';
      // 复刻真实 renderIssues 的分组渲染分支：折叠组不渲染 issueCard
      let cards = [];
      renderIssues = () => {
        cards = [];
        groupIssuesBy(state.audit.issues, 'review_status').forEach((group) => {
          const key = issueGroupKey('review_status', group.name);
          if (!isIssueGroupCollapsed(key)) {
            group.items.forEach((item) => cards.push(issueCard(item, '')));
          }
        });
      };
      request = async () => ({reviewed_at: '2026-12-10', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const selectTarget = makeElement('input');
      selectTarget.dataset.focusKey = `select:${target.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [selectTarget] : [];

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const cardByKey = (key) => cards.find((card) => findFocus(card, key));
      const hasSelected = (card) => Boolean(card) && String(card.className).split(' ').includes('selected');

      return (async () => {
        renderIssues();
        const groups = groupIssuesBy(state.audit.issues, 'review_status');
        const before = {
          groupNames: groups.map((group) => group.name),
          targetGroupName: groupIssuesBy([target], 'review_status')[0].name,
          unreviewedCollapsed: state.issueCollapsedGroups.has('review_status:未复核'),
          confirmedCollapsed: state.issueCollapsedGroups.has('review_status:已确认'),
          hasTargetCard: Boolean(cardByKey(`select:${target.id}`))
        };
        jumpToNextUnreviewed();
        const targetCard = cardByKey(`select:${target.id}`);
        const confirm = findFocus(targetCard, `quick-review:${target.id}:confirmed`);
        const after = {
          unreviewedCollapsed: state.issueCollapsedGroups.has('review_status:未复核'),
          confirmedCollapsed: state.issueCollapsedGroups.has('review_status:已确认'),
          cursor: state.selectedIssue,
          targetHasSelected: hasSelected(targetCard),
          hasConfirmButton: Boolean(confirm),
          confirmDisabled: confirm?.disabled
        };
        await confirm.listeners.click[0]();
        const afterReview = {
          review: state.reviews.get(target.id),
          cursor: state.selectedIssue,
          targetGroupName: groupIssuesBy([target], 'review_status')[0].name,
          hasTargetCard: Boolean(cardByKey(`select:${target.id}`)),
          confirmedCollapsed: state.issueCollapsedGroups.has('review_status:已确认')
        };
        return {before, after, afterReview};
      })();
    ''')
    assert result['before'] == {
        'groupNames': ['未复核', '已确认', '误报'],
        'targetGroupName': '未复核',
        'unreviewedCollapsed': True,
        'confirmedCollapsed': True,
        'hasTargetCard': False,
    }
    assert result['after'] == {
        'unreviewedCollapsed': False,
        'confirmedCollapsed': True,
        'cursor': 'b' * 32,
        'targetHasSelected': True,
        'hasConfirmButton': True,
        'confirmDisabled': False,
    }
    # 快捷确认后目标按 review_status 重新归入「已确认」组；该组仍折叠，卡片随之隐藏
    assert result['afterReview'] == {
        'review': 'confirmed',
        'cursor': 'b' * 32,
        'targetGroupName': '已确认',
        'hasTargetCard': False,
        'confirmedCollapsed': True,
    }


def test_ui_jump_next_unreviewed_adapts_rule_group():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    group_start = app_js.index('function groupIssuesBy(')
    group_end = app_js.index('\n  function ', group_start + 1)
    group_body = app_js[group_start:group_end]
    assert "mode === 'rule' ? issueGroupRule(issue)" in group_body
    assert "mode === 'review_status' ? issueReviewStatusGroup(issue)" in group_body

    rule_start = app_js.index('function issueGroupRule(')
    rule_end = app_js.index('\n  function ', rule_start + 1)
    assert 'issueIdentity(issue).rule_id' in app_js[rule_start:rule_end]

    mode_start = app_js.index('function issueGroupModeFromValue(')
    mode_end = app_js.index('\n  function ', mode_start + 1)
    assert "value === 'file' || value === 'rule' || value === 'review_status' ? value : 'flat'" in app_js[mode_start:mode_end]

    expand_start = app_js.index('function ensureIssueGroupExpanded(')
    expand_end = app_js.index('\n  function ', expand_start + 1)
    expand_body = app_js[expand_start:expand_end]
    assert 'const mode = issueGroupMode();' in expand_body
    assert 'groupIssuesBy([issue], mode)[0]' in expand_body
    assert 'state.issueCollapsedGroups.delete(issueGroupKey(mode, group.name))' in expand_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id, ruleId) => ({id: id.repeat(32), title: `Finding ${id}`,
        severity: 'high', rule_id: ruleId, review_status: 'unreviewed', category: 'other',
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b', 'lg.rule.alpha');
      const other = issue('c', 'lg.rule.beta');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'rule';
      state.issueCollapsedGroups = new Set(['rule:lg.rule.alpha', 'rule:lg.rule.beta']);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [target, other]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'rule';
      // 复刻真实 renderIssues 的分组渲染分支：折叠组不渲染 issueCard
      let cards = [];
      renderIssues = () => {
        cards = [];
        groupIssuesBy(state.audit.issues, 'rule').forEach((group) => {
          const key = issueGroupKey('rule', group.name);
          if (!isIssueGroupCollapsed(key)) {
            group.items.forEach((item) => cards.push(issueCard(item, '')));
          }
        });
      };
      request = async () => ({reviewed_at: '2026-12-10', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const selectTarget = makeElement('input');
      selectTarget.dataset.focusKey = `select:${target.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [selectTarget] : [];

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const cardByKey = (key) => cards.find((card) => findFocus(card, key));
      const hasSelected = (card) => Boolean(card) && String(card.className).split(' ').includes('selected');

      return (async () => {
        renderIssues();
        const before = {
          groupNames: groupIssuesBy(state.audit.issues, 'rule').map((group) => group.name),
          targetGroupName: groupIssuesBy([target], 'rule')[0].name,
          alphaCollapsed: state.issueCollapsedGroups.has('rule:lg.rule.alpha'),
          betaCollapsed: state.issueCollapsedGroups.has('rule:lg.rule.beta'),
          hasTargetCard: Boolean(cardByKey(`select:${target.id}`))
        };
        jumpToNextUnreviewed();
        const targetCard = cardByKey(`select:${target.id}`);
        const confirm = findFocus(targetCard, `quick-review:${target.id}:confirmed`);
        const after = {
          alphaCollapsed: state.issueCollapsedGroups.has('rule:lg.rule.alpha'),
          betaCollapsed: state.issueCollapsedGroups.has('rule:lg.rule.beta'),
          cursor: state.selectedIssue,
          targetHasSelected: hasSelected(targetCard),
          otherHasCard: Boolean(cardByKey(`select:${other.id}`)),
          hasConfirmButton: Boolean(confirm),
          confirmDisabled: confirm?.disabled
        };
        await confirm.listeners.click[0]();
        const afterReview = {
          review: state.reviews.get(target.id),
          targetHasSelected: hasSelected(cardByKey(`select:${target.id}`))
        };
        return {before, after, afterReview};
      })();
    ''')
    assert result['before'] == {
        'groupNames': ['lg.rule.alpha', 'lg.rule.beta'],
        'targetGroupName': 'lg.rule.alpha',
        'alphaCollapsed': True,
        'betaCollapsed': True,
        'hasTargetCard': False,
    }
    assert result['after'] == {
        'alphaCollapsed': False,
        'betaCollapsed': True,
        'cursor': 'b' * 32,
        'targetHasSelected': True,
        'otherHasCard': False,
        'hasConfirmButton': True,
        'confirmDisabled': False,
    }
    # rule 分组不随复核状态变化，快捷确认后目标卡仍留在原组并保持高亮
    assert result['afterReview'] == {
        'review': 'confirmed',
        'targetHasSelected': True,
    }


def test_ui_jump_next_unreviewed_flat_mode_keeps_collapse_state_untouched():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    expand_start = app_js.index('function ensureIssueGroupExpanded(')
    expand_end = app_js.index('\n  function ', expand_start + 1)
    expand_body = app_js[expand_start:expand_end]
    assert "if (mode === 'flat') return false;" in expand_body
    assert 'groupIssuesBy([issue], mode)[0]' in expand_body
    assert 'state.issueCollapsedGroups.delete(issueGroupKey(mode, group.name))' in expand_body

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert jump_body.index('ensureIssueGroupExpanded(issue);') < jump_body.index('state.selectedIssue = id;')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'button.dataset.focusKey = `quick-review:${id}:${decision}`;' in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag)
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      const other = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      // 遗留的其他模式折叠态：平铺跳转既不应清理，也不应新增
      const collapsedBefore = new Set(['file:src/b.py', 'rule:lg.rule.b']);
      state.issueCollapsedGroups = new Set(collapsedBefore);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [target, other]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      isActive = () => false;
      issueGroupMode = () => 'flat';
      // 复刻真实 renderIssues 的平铺分支：所有问题直接渲染卡片
      let cards = [];
      renderIssues = () => {
        cards = state.audit.issues.map((item) => issueCard(item, ''));
      };
      request = async () => ({reviewed_at: '2026-12-10', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      const selectTarget = makeElement('input');
      selectTarget.dataset.focusKey = `select:${target.id}`;
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? [selectTarget] : [];

      const findFocus = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findFocus(child, key);
          if (found) return found;
        }
        return null;
      };
      const cardByKey = (key) => cards.find((card) => findFocus(card, key));
      const hasSelected = (card) => Boolean(card) && String(card.className).split(' ').includes('selected');
      const collapsedSnapshot = () => [...state.issueCollapsedGroups].sort();

      return (async () => {
        renderIssues();
        const before = {
          collapsed: collapsedSnapshot(),
          targetHasSelected: hasSelected(cardByKey(`select:${target.id}`))
        };
        const expanded = ensureIssueGroupExpanded(target);
        jumpToNextUnreviewed();
        const targetCard = cardByKey(`select:${target.id}`);
        const confirm = findFocus(targetCard, `quick-review:${target.id}:confirmed`);
        const after = {
          expanded,
          collapsed: collapsedSnapshot(),
          cursor: state.selectedIssue,
          targetHasSelected: hasSelected(targetCard),
          otherHasSelected: hasSelected(cardByKey(`select:${other.id}`)),
          focusKey: globalThis.document.activeElement?.dataset?.focusKey,
          hasConfirmButton: Boolean(confirm),
          confirmDisabled: confirm?.disabled
        };
        await confirm.listeners.click[0]();
        const afterReview = {
          review: state.reviews.get(target.id),
          targetHasSelected: hasSelected(cardByKey(`select:${target.id}`))
        };
        return {before, after, afterReview};
      })();
    ''')
    assert result['before'] == {
        'collapsed': ['file:src/b.py', 'rule:lg.rule.b'],
        'targetHasSelected': False,
    }
    assert result['after'] == {
        'expanded': False,
        'collapsed': ['file:src/b.py', 'rule:lg.rule.b'],
        'cursor': 'b' * 32,
        'targetHasSelected': True,
        'otherHasSelected': False,
        'focusKey': 'select:' + 'b' * 32,
        'hasConfirmButton': True,
        'confirmDisabled': False,
    }
    assert result['afterReview'] == {
        'review': 'confirmed',
        'targetHasSelected': True,
    }


def test_ui_jump_repeatedly_keeps_select_all_control_state():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    controls_start = app_js.index('function updateControls(')
    controls_end = app_js.index('\n  function ', controls_start + 1)
    controls_body = app_js[controls_start:controls_end]
    assert "$('select-all-issues').disabled = !state.ready || isActive() || state.batchReviewing || !state.visibleIssueIds?.length;" in controls_body

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert 'renderJumpNextUnreviewedButton();\n    updateControls();' in render_body

    select_all_block = render_body[render_body.index("const selectAll = $('select-all-issues');"):]
    select_all_block = select_all_block[:select_all_block.index('\n    }')]
    assert 'selectAll.checked' in select_all_block
    assert 'selectAll.indeterminate' in select_all_block

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'state.selectedIssue = id;' in jump_body
    assert 'renderIssues();' in jump_body
    assert 'selectedIssues' not in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const issuesList = [issue('b'), issue('c'), issue('d')];
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set([issuesList[0].id]);
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: issuesList};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const selectAll = document.getElementById('select-all-issues');
      // 复刻真实 renderIssues 的平铺分支：可见列表/全选三态，再走真实 updateControls 链
      let updateCalls = 0;
      const realUpdateControls = updateControls;
      updateControls = () => { updateCalls += 1; realUpdateControls(); };
      renderIssues = () => {
        state.visibleIssueIds = issuesList.map((item) => item.id);
        const selectedVisible = state.visibleIssueIds.filter((id) => state.selectedIssues.has(id)).length;
        selectAll.checked = state.visibleIssueIds.length > 0 && selectedVisible === state.visibleIssueIds.length;
        selectAll.indeterminate = selectedVisible > 0 && selectedVisible < state.visibleIssueIds.length;
        updateControls();
      };
      const list = document.getElementById('issues-list');
      const focusables = issuesList.map((item) => {
        const select = makeElement('input');
        select.dataset.focusKey = `select:${item.id}`;
        return select;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];

      const snapshot = () => ({
        disabled: selectAll.disabled,
        checked: selectAll.checked,
        indeterminate: selectAll.indeterminate,
        selectedCount: state.selectedIssues.size,
        batchConfirmDisabled: document.getElementById('batch-confirm').disabled
      });

      renderIssues();
      const initialCalls = updateCalls;
      const before = snapshot();
      const firstJump = jumpToNextUnreviewed();
      const afterFirst = snapshot();
      const secondJump = jumpToNextUnreviewed();
      const afterSecond = snapshot();
      return {
        before, afterFirst, afterSecond, firstJump, secondJump,
        updateCalls: updateCalls - initialCalls,
        cursor: state.selectedIssue
      };
    ''')
    expected = {
        'disabled': False,
        'checked': False,
        'indeterminate': True,
        'selectedCount': 1,
        'batchConfirmDisabled': False,
    }
    assert result['before'] == expected
    assert result['afterFirst'] == expected
    assert result['afterSecond'] == expected
    assert result['firstJump'] is True
    assert result['secondJump'] is True
    assert result['updateCalls'] == 2
    assert result['cursor'] == 'c' * 32


def test_ui_jump_keeps_select_all_focusability_and_tristate():
    static_dir = Path(__file__).resolve().parents[1] / 'localguard' / 'static'
    app_js = (static_dir / 'app.js').read_text(encoding='utf-8')
    html = (static_dir / 'index.html').read_text(encoding='utf-8')

    assert '<input id="select-all-issues" type="checkbox" disabled>' in html
    # 实际 DOM：全选框在 .findings-toolbar，位于 #issues-list 之前；
    # 它是原生可聚焦元素，但从问题卡选择框向后 Tab 不会到达它。
    assert html.index('id="select-all-issues"') < html.index('id="issues-list"')
    assert "selectAll.dataset" not in app_js
    assert "'#select-all-issues'" not in app_js

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const issuesList = [issue('b'), issue('c'), issue('d')];
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set([issuesList[0].id]);
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: issuesList};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const selectAll = document.getElementById('select-all-issues');
      selectAll.type = 'checkbox';
      renderIssues = () => {
        state.visibleIssueIds = issuesList.map((item) => item.id);
        const selectedVisible = state.visibleIssueIds.filter((id) => state.selectedIssues.has(id)).length;
        selectAll.checked = state.visibleIssueIds.length > 0 && selectedVisible === state.visibleIssueIds.length;
        selectAll.indeterminate = selectedVisible > 0 && selectedVisible < state.visibleIssueIds.length;
        updateControls();
      };
      const list = document.getElementById('issues-list');
      const focusables = issuesList.map((item) => {
        const select = makeElement('input');
        select.dataset.focusKey = `select:${item.id}`;
        return select;
      });
      list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];

      const snapshot = () => ({
        disabled: selectAll.disabled,
        checked: selectAll.checked,
        indeterminate: selectAll.indeterminate,
        focusKey: Object.hasOwn(selectAll.dataset, 'focusKey') ? selectAll.dataset.focusKey : null,
        listeners: (selectAll.listeners.change || []).length
      });

      renderIssues();
      const before = snapshot();
      jumpToNextUnreviewed();
      jumpToNextUnreviewed();
      const after = snapshot();
      selectAll.focus();
      return {
        before, after,
        type: selectAll.type,
        canFocus: globalThis.document.activeElement === selectAll,
        cursor: state.selectedIssue
      };
    ''')
    expected = {
        'disabled': False,
        'checked': False,
        'indeterminate': True,
        'focusKey': None,
        'listeners': 0,
    }
    assert result['before'] == expected
    assert result['after'] == expected
    assert result['type'] == 'checkbox'
    assert result['canFocus'] is True
    assert result['cursor'] == 'c' * 32


def test_ui_jump_twice_moves_focus_and_highlight_with_cursor():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert jump_body.index('state.selectedIssue = id;') < jump_body.index('renderIssues();')
    assert 'const focusKey = `select:${id}`;' in jump_body
    assert jump_body.index('renderIssues();') < jump_body.index('focusIssueByKey(focusKey)')

    focus_start = app_js.index('function focusIssueByKey(')
    focus_end = app_js.index('\n  function ', focus_start + 1)
    focus_body = app_js[focus_start:focus_end]
    assert '.find((item) => item.dataset.focusKey === focusKey);' in focus_body
    assert 'target.focus({ preventScroll: true })' in focus_body

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.dataset.focusKey = `select:${id}`;' in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let cards = [];
      // 复刻真实 renderIssues 的平铺分支：重建卡片并暴露焦点控件
      renderIssues = () => {
        cards = [issueCard(first), issueCard(second)];
        const focusables = [];
        cards.forEach((card) => {
          const select = card.children[0].children.find((child) => child.className === 'issue-select');
          focusables.push(select);
          for (const child of card.children[0].children) {
            if (child.dataset?.focusKey) focusables.push(child);
          }
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const selectOf = (index) => cards[index].children[0].children.find((child) => child.className === 'issue-select');
      const selected = (index) => String(cards[index].className).split(' ').includes('selected');
      const snapshot = () => ({
        cursor: state.selectedIssue,
        activeFocusKey: globalThis.document.activeElement?.dataset?.focusKey || '',
        firstSelected: selected(0),
        secondSelected: selected(1),
        firstFocused: selectOf(0).focused,
        secondFocused: selectOf(1).focused
      });

      renderIssues();
      const initial = snapshot();
      const firstJump = jumpToNextUnreviewed();
      const afterFirst = snapshot();
      const secondJump = jumpToNextUnreviewed();
      const afterSecond = snapshot();
      return {initial, afterFirst, afterSecond, firstJump, secondJump};
    ''')
    assert result['firstJump'] is True
    assert result['secondJump'] is True
    assert result['initial'] == {
        'cursor': '',
        'activeFocusKey': '',
        'firstSelected': False,
        'secondSelected': False,
        'firstFocused': False,
        'secondFocused': False,
    }
    assert result['afterFirst'] == {
        'cursor': 'b' * 32,
        'activeFocusKey': 'select:' + 'b' * 32,
        'firstSelected': True,
        'secondSelected': False,
        'firstFocused': True,
        'secondFocused': False,
    }
    assert result['afterSecond'] == {
        'cursor': 'c' * 32,
        'activeFocusKey': 'select:' + 'c' * 32,
        'firstSelected': False,
        'secondSelected': True,
        'firstFocused': False,
        'secondFocused': True,
    }


def test_ui_jump_group_mode_scrolls_target_into_center_and_keeps_scroll_top():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    focus_start = app_js.index('function focusIssueByKey(')
    focus_end = app_js.index('\n  function ', focus_start + 1)
    focus_body = app_js[focus_start:focus_end]
    assert "target.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'auto' });" in focus_body

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert 'const scrollTop = list.scrollTop;' in render_body
    assert render_body.index('const scrollTop = list.scrollTop;') < render_body.index('list.scrollTop = scrollTop;')

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'focusIssueByKey(focusKey)' in jump_body

    result = run_ui('''
      const elements = {};
      const store = new Map();
      const scrollCalls = [];
      const makeElement = (tag = '') => ({
        tag, id: '', textContent: '', value: '', hidden: false, disabled: false,
        dataset: {}, attrs: {}, className: '', options: [], children: [], scrollTop: 0,
        classList: {toggle() {}, remove() {}, add() {}},
        append(...items) { this.children.push(...items); },
        replaceChildren(...items) { this.children = items; },
        addEventListener() {}, contains() { return false; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) {
          scrollCalls.push({focusKey: this.dataset.focusKey || '', options});
        },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      globalThis.localStorage = {
        getItem: (key) => store.has(key) ? store.get(key) : null,
        setItem: (key, value) => store.set(key, String(value)),
        removeItem: (key) => store.delete(key)
      };
      populateFindingFilters = () => {};
      renderSeverityReviewProgress = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      renderSeverityFilterCounts = () => {};
      const id = 'b'.repeat(32);
      const pending = {id, title: 'Finding b', severity: 'high',
        review_status: 'unreviewed', category: 'other',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.selectedIssue = '';
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set(['file:src/b.py']);
      state.audit = {audit_id: 'audit-1', status: 'completed', issues: [pending]};
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      const list = document.getElementById('issues-list');
      list.scrollTop = 320;
      const target = makeElement('input');
      target.dataset.focusKey = `select:${id}`;
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        return state.issueCollapsedGroups.has('file:src/b.py') ? [] : [target];
      };
      const realRenderIssues = renderIssues;
      const renderScrollTop = [];
      renderIssues = () => {
        renderScrollTop.push(list.scrollTop);
        realRenderIssues();
        renderScrollTop.push(list.scrollTop);
      };
      const scrollTopBefore = list.scrollTop;
      const handled = jumpToNextUnreviewed();
      return {
        handled,
        scrollTopBefore,
        scrollTopAfter: list.scrollTop,
        renderScrollTop,
        scrollCalls,
        groupExpanded: !state.issueCollapsedGroups.has('file:src/b.py'),
        focused: target.focused,
        cursor: state.selectedIssue
      };
    ''')
    assert result['handled'] is True
    assert result['groupExpanded'] is True
    assert result['focused'] is True
    assert result['cursor'] == 'b' * 32
    assert result['scrollTopBefore'] == 320
    assert result['scrollTopAfter'] == 320
    # 一次重渲染，进入/退出时 scrollTop 均为 320
    assert result['renderScrollTop'] == [320, 320]
    assert result['scrollCalls'] == [{
        'focusKey': 'select:' + 'b' * 32,
        'options': {'block': 'center', 'inline': 'nearest', 'behavior': 'auto'},
    }]


def test_ui_jump_selected_card_keeps_copy_location_button_enabled():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "node('button', 'button text-button issue-copy-location', '复制定位')" in card_body
    assert 'copyLocationButton.disabled = !issueCopyLocationText(issue);' in card_body
    assert 'copyLocationButton.dataset.focusKey = `copy:${id}`;' in card_body
    assert "`复制定位：${text(issue.title, id)}`" in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        for (const child of card.children[0].children) {
          if (child.dataset?.focusKey) focusables.push(child);
        }
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByKey(child, key);
          if (found) return found;
        }
        return null;
      };
      renderIssues();
      const handled = jumpToNextUnreviewed();
      const copy = findByKey(card, `copy:${target.id}`);
      return {
        handled,
        selectedIssue: state.selectedIssue,
        hasSelectedClass: String(card.className).split(' ').includes('selected'),
        focusKey: globalThis.document.activeElement?.dataset?.focusKey,
        copyExists: Boolean(copy),
        copyClassName: copy?.className,
        copyFocusKey: copy?.dataset?.focusKey,
        copyLabel: copy?.attrs?.['aria-label'],
        copyDisabled: copy?.disabled,
        copyHasClickHandler: Boolean(copy?.listeners?.click?.length)
      };
    ''')
    assert result['handled'] is True
    assert result['selectedIssue'] == 'b' * 32
    assert result['hasSelectedClass'] is True
    assert result['focusKey'] == 'select:' + 'b' * 32
    assert result['copyExists'] is True
    assert 'issue-copy-location' in result['copyClassName']
    assert result['copyFocusKey'] == 'copy:' + 'b' * 32
    assert '复制定位' in result['copyLabel']
    assert result['copyDisabled'] is False
    assert result['copyHasClickHandler'] is True


def test_ui_jump_highlight_is_visually_separate_from_checkbox_checked():
    static_dir = Path(__file__).resolve().parents[1] / 'localguard' / 'static'
    app_js = (static_dir / 'app.js').read_text(encoding='utf-8')
    style_css = (static_dir / 'style.css').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.checked = state.selectedIssues.has(id);' in card_body

    selected_start = style_css.index('.issue-card.selected {')
    selected_rule = style_css[selected_start:style_css.index('}', selected_start)]
    assert 'box-shadow' in selected_rule
    checkbox_rules = [line for line in style_css.splitlines()
                      if 'input[type="checkbox"]' in line or '.issue-select' in line]
    assert checkbox_rules
    assert all('.selected' not in line for line in checkbox_rules)
    assert '.issue-card.selected .issue-select' not in style_css
    assert '.issue-select.selected' not in style_css

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = card.children[0].children.filter((child) => child.dataset?.focusKey);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const checkbox = () => card.children[0].children.find((child) => child.className === 'issue-select');
      const hasSelectedClass = () => String(card.className).split(' ').includes('selected');

      renderIssues();
      jumpToNextUnreviewed();
      const afterJump = {
        selectedIssue: state.selectedIssue,
        cardSelected: hasSelectedClass(),
        checkboxChecked: checkbox().checked,
        checkboxDisabled: checkbox().disabled
      };
      // 批量勾选与卡片高亮来自不同状态，可同时存在
      state.selectedIssues.add(target.id);
      renderIssues();
      const coexisting = {
        cardSelected: hasSelectedClass(),
        checkboxChecked: checkbox().checked
      };
      return {afterJump, coexisting};
    ''')
    assert result['afterJump'] == {
        'selectedIssue': 'b' * 32,
        'cardSelected': True,
        'checkboxChecked': False,
        'checkboxDisabled': False,
    }
    assert result['coexisting'] == {
        'cardSelected': True,
        'checkboxChecked': True,
    }


def test_ui_jump_highlighted_card_quick_review_disables_confirm_only():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    disabled_start = app_js.index('function issueQuickReviewDisabled(')
    disabled_end = app_js.index('\n  function ', disabled_start + 1)
    disabled_body = app_js[disabled_start:disabled_end]
    assert 'reviewOf(issue) === decision' in disabled_body

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'button.disabled = issueQuickReviewDisabled(issue, decision);' in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      request = async () => ({reviewed_at: '2026-12-10', reviewer: 'tester'});
      announce = () => {};
      pollLogs = () => {};
      loadReviewSummary = () => {};
      loadAuditReviewHistory = () => {};
      loadRecentAudits = () => {};
      renderStats = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = card.children[0].children.filter((child) => child.dataset?.focusKey);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const buttons = () => ({
        confirm: findByKey(card, `quick-review:${target.id}:confirmed`),
        falsePositive: findByKey(card, `quick-review:${target.id}:false_positive`)
      });
      const selected = () => String(card.className).split(' ').includes('selected');

      return (async () => {
        renderIssues();
        jumpToNextUnreviewed();
        const beforeButtons = buttons();
        const before = {
          cursor: state.selectedIssue,
          cardSelected: selected(),
          confirmDisabled: beforeButtons.confirm.disabled,
          falsePositiveDisabled: beforeButtons.falsePositive.disabled
        };
        await beforeButtons.confirm.listeners.click[0]();
        const afterButtons = buttons();
        const after = {
          review: state.reviews.get(target.id),
          cursor: state.selectedIssue,
          cardSelected: selected(),
          confirmDisabled: afterButtons.confirm.disabled,
          falsePositiveDisabled: afterButtons.falsePositive.disabled
        };
        return {before, after};
      })();
    ''')
    assert result['before'] == {
        'cursor': 'b' * 32,
        'cardSelected': True,
        'confirmDisabled': False,
        'falsePositiveDisabled': False,
    }
    assert result['after'] == {
        'review': 'confirmed',
        'cursor': 'b' * 32,
        'cardSelected': True,
        'confirmDisabled': True,
        'falsePositiveDisabled': False,
    }


def test_ui_jump_keeps_batch_bar_state_from_visible_selection():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    selected_start = app_js.index('function selectedVisibleIssueIds(')
    selected_end = app_js.index('\n  function ', selected_start + 1)
    selected_body = app_js[selected_start:selected_end]
    assert 'new Set(state.visibleIssueIds || [])' in selected_body
    assert '[...state.selectedIssues].filter((id) => visible.has(id))' in selected_body

    bar_start = app_js.index('function renderBatchSelectionBar(')
    bar_end = app_js.index('\n  function ', bar_start + 1)
    bar_body = app_js[bar_start:bar_end]
    assert 'const count = selectedVisibleIssueIds().length;' in bar_body
    assert 'bar.hidden = count === 0;' in bar_body

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    assert 'renderBatchSelectionBar();' in app_js[render_start:render_end]

    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'selectedIssues' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      const selectedOther = issue('c');
      const hiddenOther = issue('d');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set([selectedOther.id]);
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed',
        issues: [target, selectedOther, hiddenOther]};
      issues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      const bar = document.getElementById('batch-selection-bar');
      let visibleIds = [target.id, selectedOther.id];
      visibleIssues = () => state.audit.issues.filter((item) => visibleIds.includes(item.id));
      // 复刻 renderIssues 中可见列表赋值 + 真实批量提示条渲染
      renderIssues = () => {
        state.visibleIssueIds = visibleIds;
        renderBatchSelectionBar();
        updateControls();
        const focusables = [target, selectedOther].map((item) => {
          const select = makeElement('input');
          select.dataset.focusKey = `select:${item.id}`;
          return select;
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const snapshot = () => ({
        hidden: bar.hidden,
        count: document.getElementById('batch-selection-count').textContent,
        confirmDisabled: document.getElementById('batch-confirm-selected').disabled,
        visibleSelection: selectedVisibleIssueIds().map((id) => id.slice(0, 1))
      });

      renderIssues();
      const beforeVisible = snapshot();
      const firstJump = jumpToNextUnreviewed();
      const afterVisible = snapshot();

      state.selectedIssues = new Set([hiddenOther.id]);
      visibleIds = [target.id];
      renderIssues();
      const beforeHidden = snapshot();
      const secondJump = jumpToNextUnreviewed();
      const afterHidden = snapshot();
      return {beforeVisible, afterVisible, beforeHidden, afterHidden, firstJump, secondJump,
        cursor: state.selectedIssue};
    ''')
    shown = {
        'hidden': False,
        'count': '已选 1 项',
        'confirmDisabled': False,
        'visibleSelection': ['c'],
    }
    hidden = {
        'hidden': True,
        'count': '已选 0 项',
        'confirmDisabled': True,
        'visibleSelection': [],
    }
    assert result['firstJump'] is True
    assert result['secondJump'] is True
    assert result['beforeVisible'] == shown
    assert result['afterVisible'] == shown
    assert result['beforeHidden'] == hidden
    assert result['afterHidden'] == hidden
    assert result['cursor'] == 'b' * 32


def test_ui_jump_still_renders_and_focuses_target_during_batch_review():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    disabled_start = app_js.index('function jumpNextUnreviewedDisabled(')
    disabled_end = app_js.index('\n  function ', disabled_start + 1)
    assert 'batchReviewing' not in app_js[disabled_start:disabled_end]

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    assert 'batchReviewing' not in app_js[render_start:render_end]

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.disabled = !state.ready || state.batchReviewing || !id;' in card_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const target = issue('b');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = true;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      const jumpButton = document.getElementById('jump-next-unreviewed');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = card.children[0].children.filter((child) => child.dataset?.focusKey);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
        renderJumpNextUnreviewedButton();
      };
      const checkbox = () => card.children[0].children.find((child) => child.className === 'issue-select');

      renderIssues();
      const before = {
        batchReviewing: state.batchReviewing,
        jumpDisabled: jumpButton.disabled,
        cardRendered: Boolean(card),
        cardSelected: String(card.className).split(' ').includes('selected'),
        checkboxDisabled: checkbox().disabled,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      };
      const handled = jumpToNextUnreviewed();
      const after = {
        batchReviewing: state.batchReviewing,
        handled,
        cursor: state.selectedIssue,
        jumpDisabled: jumpButton.disabled,
        cardRendered: Boolean(card),
        cardSelected: String(card.className).split(' ').includes('selected'),
        checkboxDisabled: checkbox().disabled,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      };
      return {before, after};
    ''')
    assert result['before'] == {
        'batchReviewing': True,
        'jumpDisabled': False,
        'cardRendered': True,
        'cardSelected': False,
        'checkboxDisabled': True,
        'focusKey': '',
    }
    assert result['after'] == {
        'batchReviewing': True,
        'handled': True,
        'cursor': 'b' * 32,
        'jumpDisabled': False,
        'cardRendered': True,
        'cardSelected': True,
        'checkboxDisabled': True,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_survives_group_toggle_and_reopens_same_target():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    toggle_start = app_js.index('function toggleIssueGroupCollapsed(')
    toggle_end = app_js.index('\n  function ', toggle_start + 1)
    toggle_body = app_js[toggle_start:toggle_end]
    assert 'state.issueCollapsedGroups' in toggle_body
    assert 'selectedIssue' not in toggle_body

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert "toggle.addEventListener('click', () => {" in render_body
    assert 'toggleIssueGroupCollapsed(key);' in render_body
    assert 'selectedIssue' not in render_body[render_body.index("toggle.addEventListener('click'"):render_body.index("toggle.addEventListener('click'") + 160]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'file';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'file';
      announce = () => {};
      const list = document.getElementById('issues-list');
      const key = 'file:src/b.py';
      let toggle = null;
      let card = null;
      renderIssues = () => {
        const focusables = [];
        toggle = node('button', 'button text-button issue-group-toggle', issueGroupLabel('src/b.py', [target]));
        toggle.dataset.focusKey = `issue-group:${key}`;
        toggle.setAttribute('aria-expanded', String(!isIssueGroupCollapsed(key)));
        toggle.addEventListener('click', () => { toggleIssueGroupCollapsed(key); renderIssues(); });
        focusables.push(toggle);
        card = null;
        if (!isIssueGroupCollapsed(key)) {
          card = issueCard(target);
          for (const child of card.children[0].children) {
            if (child.dataset?.focusKey) focusables.push(child);
          }
        }
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const snapshot = () => ({
        collapsed: state.issueCollapsedGroups.has(key),
        cursor: state.selectedIssue,
        cardRendered: Boolean(card),
        cardSelected: card ? String(card.className).split(' ').includes('selected') : false,
        toggleExpanded: toggle.getAttribute('aria-expanded'),
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      });

      renderIssues();
      const firstJump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      toggle.listeners.click[0]();
      const afterToggle = snapshot();
      const secondJump = jumpToNextUnreviewed();
      const afterSecond = snapshot();
      return {firstJump, secondJump, afterJump, afterToggle, afterSecond};
    ''')
    assert result['firstJump'] is True
    assert result['secondJump'] is True
    assert result['afterJump'] == {
        'collapsed': False,
        'cursor': 'b' * 32,
        'cardRendered': True,
        'cardSelected': True,
        'toggleExpanded': 'true',
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['afterToggle'] == {
        'collapsed': True,
        'cursor': 'b' * 32,
        'cardRendered': False,
        'cardSelected': False,
        'toggleExpanded': 'false',
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['afterSecond'] == {
        'collapsed': False,
        'cursor': 'b' * 32,
        'cardRendered': True,
        'cardSelected': True,
        'toggleExpanded': 'true',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_follows_search_filter_and_resets_skip_count():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    disabled_start = app_js.index('function jumpNextUnreviewedDisabled(')
    disabled_end = app_js.index('\n  function ', disabled_start + 1)
    disabled_body = app_js[disabled_start:disabled_end]
    assert '!issues().length' in disabled_body
    assert '!nextUnreviewedVisibleIssue()' in disabled_body

    button_start = app_js.index('function renderJumpNextUnreviewedButton(')
    button_end = app_js.index('\n  function ', button_start + 1)
    assert "hasUnreviewed ? '下一待复核' : '无待复核'" in app_js[button_start:button_end]

    render_start = app_js.index('function renderIssues(')
    render_end = app_js.index('\n  function ', render_start + 1)
    render_body = app_js[render_start:render_end]
    assert 'const signature = issuePageSignature(filtered);' in render_body
    assert render_body.index('resetJumpSkipCount();') > render_body.index('const signature = issuePageSignature(filtered);')

    next_start = app_js.index('function nextUnreviewedVisibleIssue(')
    next_end = app_js.index('\n  function ', next_start + 1)
    assert 'visibleIssues().filter' in app_js[next_start:next_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        contains() { return false; },
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const issue = (id) => ({id: id.repeat(32), title: `Finding ${id}`, severity: 'high',
        review_status: 'unreviewed', category: 'other', rule_id: `lg.rule.${id}`,
        locations: [{path: `src/${id}.py`, line: '11'}]});
      const first = issue('b');
      const second = issue('c');
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.issueRenderLimit = 50;
      state.issuePageSignature = '';
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [first, second]};
      issues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      issueFilters = () => ({severity: 'all', review: 'all', triage: 'all',
        rule_id: 'all', scanner: 'all', search: '', title_search: ''});
      announce = () => {};
      populateFindingFilters = () => {};
      renderIssuePaginationNav = () => {};
      issueReviewProgress = () => ({reviewed: 0, total: 2, percent: 0});
      renderSeverityReviewProgress = () => {};
      renderBatchSelectionBar = () => {};
      updateIssueBulkCopyButton = () => {};
      updateIssueGroupBulkButtons = () => {};
      updateIssueGroupSummary = () => {};
      renderSeverityFilterCounts = () => {};
      saveIssueGroupState = () => {};
      saveIssueFilterState = () => {};
      const list = document.getElementById('issues-list');
      const jumpButton = document.getElementById('jump-next-unreviewed');
      let visibleIds = [first.id, second.id];
      visibleIssues = () => state.audit.issues.filter((item) => visibleIds.includes(item.id));
      list.querySelectorAll = (selector) => {
        if (selector !== '[data-focus-key]') return [];
        const output = [];
        const collect = (node) => {
          if (!node || typeof node !== 'object') return;
          if (node.dataset?.focusKey) output.push(node);
          for (const child of node.children || []) collect(child);
        };
        list.children.forEach(collect);
        return output;
      };
      const snapshot = () => ({
        disabled: jumpButton.disabled,
        text: jumpButton.textContent,
        skipCount: jumpSkipCount,
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      });

      renderIssues();
      jumpToNextUnreviewed();
      jumpToNextUnreviewed();
      const afterTwoJumps = snapshot();

      visibleIds = [first.id];
      renderIssues();
      const afterFiltered = snapshot();
      const filteredJump = jumpToNextUnreviewed();
      const afterFilteredJump = snapshot();

      visibleIds = [];
      renderIssues();
      const afterEmptyFilter = snapshot();
      const emptyJump = jumpToNextUnreviewed();
      return {afterTwoJumps, afterFiltered, filteredJump, afterFilteredJump,
        afterEmptyFilter, emptyJump};
    ''')
    assert result['afterTwoJumps'] == {
        'disabled': False,
        'text': '下一待复核',
        'skipCount': 1,
        'cursor': 'c' * 32,
        'focusKey': 'select:' + 'c' * 32,
    }
    assert result['afterFiltered'] == {
        'disabled': False,
        'text': '下一待复核',
        'skipCount': 0,
        'cursor': 'c' * 32,
        'focusKey': 'select:' + 'c' * 32,
    }
    assert result['filteredJump'] is True
    assert result['afterFilteredJump'] == {
        'disabled': False,
        'text': '下一待复核',
        'skipCount': 0,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['afterEmptyFilter'] == {
        'disabled': True,
        'text': '无待复核',
        'skipCount': 0,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['emptyJump'] is False


def test_ui_jump_highlight_keeps_triage_badge_on_card():
    static_dir = Path(__file__).resolve().parents[1] / 'localguard' / 'static'
    app_js = (static_dir / 'app.js').read_text(encoding='utf-8')
    triage_js = (static_dir / 'triage-status.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    triage_block = card_body[card_body.index('    const triage = issue.triage;'):]
    triage_block = triage_block[:triage_block.index('\n    }')]
    assert 'window.TriageStatus.badgeOf(triage)' in triage_block
    assert 'selectedIssue' not in triage_block
    assert "likely_true: '模型：可能是真的'" in triage_js

    result = run_ui('globalThis.window = globalThis;\n' + triage_js + '''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', triage: {triage_status: 'scored', verdict: 'likely_true'},
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = card.children[0].children.filter((child) => child.dataset?.focusKey);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findBadge = (node) => {
        if (!node || typeof node !== 'object') return null;
        if (String(node.className || '').includes('badge triage-likely_true')) return node;
        for (const child of node.children || []) {
          const found = findBadge(child);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const badge = findBadge(card);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          badgeExists: Boolean(badge),
          badgeClass: badge?.className,
          badgeText: badge?.textContent,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const before = snapshot();
      const jump = jumpToNextUnreviewed();
      const after = snapshot();
      return {before, after, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['before'] == {
        'cardSelected': False,
        'badgeExists': True,
        'badgeClass': 'badge triage-likely_true',
        'badgeText': '模型：可能是真的',
        'focusKey': '',
    }
    assert result['after'] == {
        'cardSelected': True,
        'badgeExists': True,
        'badgeClass': 'badge triage-likely_true',
        'badgeText': '模型：可能是真的',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_highlight_keeps_severity_badge_on_card():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const level = severity(issue);' in card_body
    assert "node('span', `badge severity-${level}`, SEVERITIES[level])" in card_body
    assert "const SEVERITIES = { critical: '严重', high: '高危'" in app_js
    severity_badge_lines = [line for line in card_body.splitlines() if '`badge severity-' in line]
    assert severity_badge_lines
    assert 'selectedIssue' not in '\n'.join(severity_badge_lines)

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b',
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = card.children[0].children.filter((child) => child.dataset?.focusKey);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findBadge = (node) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === 'badge severity-high') return node;
        for (const child of node.children || []) {
          const found = findBadge(child);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const badge = findBadge(card);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          badgeExists: Boolean(badge),
          badgeClass: badge?.className,
          badgeText: badge?.textContent,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const before = snapshot();
      const jump = jumpToNextUnreviewed();
      const after = snapshot();
      return {before, after, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['before'] == {
        'cardSelected': False,
        'badgeExists': True,
        'badgeClass': 'badge severity-high',
        'badgeText': '高危',
        'focusKey': '',
    }
    assert result['after'] == {
        'cardSelected': True,
        'badgeExists': True,
        'badgeClass': 'badge severity-high',
        'badgeText': '高危',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_highlighted_card_keeps_interactions_available():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "node('button', 'button text-button issue-copy-location', '复制定位')" in card_body
    assert 'copyLocationButton.dataset.focusKey = `copy:${id}`;' in card_body
    assert "[['confirmed', '确认'], ['false_positive', '误报']]" in card_body
    assert 'button.disabled = issueQuickReviewDisabled(issue, decision);' in card_body
    assert 'button.dataset.focusKey = `quick-review:${id}:${decision}`;' in card_body
    detail_block = card_body[card_body.index("const details = node('details', 'issue-details');"):]
    detail_block = detail_block[:detail_block.index('card.append(details);')]
    assert 'details.open = state.expandedIssues.has(id);' in detail_block
    assert '证据来源与修复建议' in detail_block
    assert 'selectedIssue' not in detail_block

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const copy = findByFocusKey(card, `copy:${id}`);
        const confirm = findByFocusKey(card, `quick-review:${id}:confirmed`);
        const details = findByClass(card, 'issue-details');
        const summary = details?.children?.[0];
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          copyExists: Boolean(copy),
          copyDisabled: copy?.disabled,
          confirmExists: Boolean(confirm),
          confirmDisabled: confirm?.disabled,
          detailExists: Boolean(details),
          detailOpen: details?.open,
          summaryText: summary?.textContent,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const before = snapshot();
      const jump = jumpToNextUnreviewed();
      const after = snapshot();
      return {before, after, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['before'] == {
        'cardSelected': False,
        'copyExists': True,
        'copyDisabled': False,
        'confirmExists': True,
        'confirmDisabled': False,
        'detailExists': True,
        'detailOpen': False,
        'summaryText': '证据来源与修复建议 · 0 条证据',
        'focusKey': '',
    }
    assert result['after'] == {
        'cardSelected': True,
        'copyExists': True,
        'copyDisabled': False,
        'confirmExists': True,
        'confirmDisabled': False,
        'detailExists': True,
        'detailOpen': False,
        'summaryText': '证据来源与修复建议 · 0 条证据',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_expanded_evidence_details():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'details.open = state.expandedIssues.has(id);' in card_body
    assert 'if (details.open) { state.expandedIssues.add(id); loadReviewHistory(id); }' in card_body
    assert 'else state.expandedIssues.delete(id);' in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'expandedIssues' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const details = findByClass(card, 'issue-details');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          detailExists: Boolean(details),
          detailOpen: details?.open,
          expandedSize: state.expandedIssues.size,
          expandedHasTarget: state.expandedIssues.has(id),
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const detail = findByClass(card, 'issue-details');
      // 模拟用户点击 summary：原生 <details> 置 open=true 并派发 toggle
      detail.open = true;
      (detail.listeners.toggle || []).forEach((listener) => listener());
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['beforeJump'] == {
        'cardSelected': False,
        'detailExists': True,
        'detailOpen': True,
        'expandedSize': 1,
        'expandedHasTarget': True,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'detailExists': True,
        'detailOpen': True,
        'expandedSize': 1,
        'expandedHasTarget': True,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_review_note_draft():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'noteInput.value = state.noteDrafts.has(id) ? state.noteDrafts.get(id) : savedNote;' in card_body
    assert "noteInput.addEventListener('input', () => state.noteDrafts.set(id, noteInput.value));" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'noteDrafts' not in app_js[jump_start:jump_end]
    assert 'reviewNotes' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const note = findByClass(card, 'review-note-input');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          inputExists: Boolean(note),
          inputValue: note?.value,
          draftHasTarget: state.noteDrafts.has(id),
          draftValue: state.noteDrafts.get(id),
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const note = findByClass(card, 'review-note-input');
      // 模拟用户输入草稿：写入 value 后派发 input 监听器，写回 noteDrafts
      note.value = '待复核：需核对第 11 行定位';
      (note.listeners.input || []).forEach((listener) => listener());
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['beforeJump'] == {
        'cardSelected': False,
        'inputExists': True,
        'inputValue': '待复核：需核对第 11 行定位',
        'draftHasTarget': True,
        'draftValue': '待复核：需核对第 11 行定位',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'inputExists': True,
        'inputValue': '待复核：需核对第 11 行定位',
        'draftHasTarget': True,
        'draftValue': '待复核：需核对第 11 行定位',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_highlight_keeps_main_review_button_enabled():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "const actions = node('div', 'review-actions');" in card_body
    assert "[['confirmed', '确认问题'], ['false_positive', '标记误报'], ['unreviewed', '待复核']]" in card_body
    assert "const button = node('button', 'review-button', label);" in card_body
    assert 'button.dataset.focusKey = `review:${id}:${value}`;' in card_body
    assert 'button.dataset.issueId = id;' in card_body
    assert 'button.disabled = !state.ready || !id || state.reviewPending.has(id);' in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    for key in ('reviewPending', 'state.reviews', 'batchReviewing', 'review-button'):
        assert key not in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const confirm = findByFocusKey(card, `review:${id}:confirmed`);
        const quick = findByFocusKey(card, `quick-review:${id}:confirmed`);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          mainExists: Boolean(confirm),
          mainClassName: confirm?.className,
          mainDisabled: confirm?.disabled,
          mainPressed: confirm?.attrs?.['aria-pressed'],
          quickSeparate: Boolean(quick) && quick !== confirm,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['beforeJump'] == {
        'cardSelected': False,
        'mainExists': True,
        'mainClassName': 'review-button',
        'mainDisabled': False,
        'mainPressed': 'false',
        'quickSeparate': True,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'mainExists': True,
        'mainClassName': 'review-button',
        'mainDisabled': False,
        'mainPressed': 'false',
        'quickSeparate': True,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_does_not_reload_review_history():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'if (details.open) loadReviewHistory(id);' in card_body
    load_start = app_js.index('async function loadReviewHistory(')
    load_end = app_js.index('\n  function ', load_start + 1)
    load_body = app_js[load_start:load_end]
    assert 'if (state.reviewHistory.has(issueId) || state.reviewHistoryLoading.has(issueId)) return;' in load_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'loadReviewHistory' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Set();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      let historyRequests = 0;
      request = async (path) => {
        historyRequests += 1;
        return {history: [{decision: 'confirmed', reviewed_at: '2026-12-13 10:00', reviewer: 'tester'}]};
      };
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const details = findByClass(card, 'issue-details');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          detailOpen: details?.open,
          historyEntries: state.reviewHistory.get(id)?.length ?? null,
          historyRequests
        };
      };

      renderIssues();
      const detail = findByClass(card, 'issue-details');
      // 模拟用户点击 summary 展开详情：置 open=true 并派发 toggle，触发 loadReviewHistory
      detail.open = true;
      (detail.listeners.toggle || []).forEach((listener) => listener());
      return loadReviewHistory(id).then(() => {
        const afterExpand = snapshot();
        const jump = jumpToNextUnreviewed();
        const afterJump = snapshot();
        return {afterExpand, afterJump, jump, cursor: state.selectedIssue};
      });
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['afterExpand'] == {
        'cardSelected': False,
        'detailOpen': True,
        'historyEntries': 1,
        'historyRequests': 1,
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'detailOpen': True,
        'historyEntries': 1,
        'historyRequests': 1,
    }


def test_ui_jump_preserves_review_error_notice():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "if (state.reviewErrors.has(id)) { const error = node('p', 'review-error', state.reviewErrors.get(id)); error.setAttribute('role', 'alert'); review.append(error); }" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'reviewErrors' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const error = findByClass(card, 'review-error');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          errorExists: Boolean(error),
          errorText: error?.textContent,
          errorRole: error?.attrs?.role,
          errorHasTarget: state.reviewErrors.has(id),
          errorMapValue: state.reviewErrors.get(id) ?? null,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const errorMessage = '复核保存失败，请重试。';
      state.reviewErrors.set(id, errorMessage);
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    expected_error = '复核保存失败，请重试。'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'errorExists': True,
        'errorText': expected_error,
        'errorRole': 'alert',
        'errorHasTarget': True,
        'errorMapValue': expected_error,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'errorExists': True,
        'errorText': expected_error,
        'errorRole': 'alert',
        'errorHasTarget': True,
        'errorMapValue': expected_error,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_review_pending_state():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'button.disabled = !state.ready || !id || state.reviewPending.has(id);' in card_body
    assert "if (state.reviewPending.has(id)) review.append(node('p', 'review-error', '正在保存复核状态…'));" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'reviewPending' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const findByText = (node, className, text) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className && node.textContent === text) return node;
        for (const child of node.children || []) {
          const found = findByText(child, className, text);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const confirm = findByFocusKey(card, `review:${id}:confirmed`);
        const pending = findByText(card, 'review-error', '正在保存复核状态…');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          mainDisabled: confirm?.disabled,
          pendingNotice: Boolean(pending),
          pendingHasTarget: state.reviewPending.has(id),
          pendingSize: state.reviewPending.size,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      state.reviewPending.add(id);
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    assert result['beforeJump'] == {
        'cardSelected': False,
        'mainDisabled': True,
        'pendingNotice': True,
        'pendingHasTarget': True,
        'pendingSize': 1,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'mainDisabled': True,
        'pendingNotice': True,
        'pendingHasTarget': True,
        'pendingSize': 1,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_saved_review_note():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const savedNote = reviewNoteOf(issue);' in card_body
    assert 'noteInput.value = state.noteDrafts.has(id) ? state.noteDrafts.get(id) : savedNote;' in card_body
    note_start = app_js.index('function reviewNoteOf(')
    note_end = app_js.index('\n  function ', note_start + 1)
    note_body = app_js[note_start:note_end]
    assert 'if (state.reviewNotes.has(id)) return state.reviewNotes.get(id);' in note_body
    assert 'return text(issue?.review_note, \'\');' in note_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'reviewNotes' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const noteInput = findByClass(card, 'review-note-input');
        const noteDisplay = findByClass(card, 'review-note-display');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          noteValue: noteInput?.value,
          noteDisplay: noteDisplay?.textContent,
          notesHasTarget: state.reviewNotes.has(id),
          notesMapValue: state.reviewNotes.get(id) ?? null,
          draftsHasTarget: state.noteDrafts.has(id),
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const savedText = '已保存的复核备注';
      state.reviewNotes.set(id, savedText);
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    saved = '已保存的复核备注'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'noteValue': saved,
        'noteDisplay': saved,
        'notesHasTarget': True,
        'notesMapValue': saved,
        'draftsHasTarget': False,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'noteValue': saved,
        'noteDisplay': saved,
        'notesHasTarget': True,
        'notesMapValue': saved,
        'draftsHasTarget': False,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_review_meta():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "const reviewStatus = node('div', 'review-status');" in card_body
    assert 'const meta = reviewMetaOf(issue);' in card_body
    assert "`最后复核：${displayReviewMeta(meta.reviewed_at)} · ${displayReviewMeta(meta.reviewer)}`" in card_body
    meta_start = app_js.index('function reviewMetaOf(')
    meta_end = app_js.index('\n  function ', meta_start + 1)
    assert 'if (state.reviewMeta.has(id)) return state.reviewMeta.get(id);' in app_js[meta_start:meta_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'reviewMeta' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const metaText = () => {
        const status = findByClass(card, 'review-status');
        const span = (status?.children || []).find((child) => String(child.textContent || '').includes('最后复核'));
        return span?.textContent || null;
      };
      const snapshot = () => {
        const meta = state.reviewMeta.get(id);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          metaLine: metaText(),
          metaHasTarget: state.reviewMeta.has(id),
          metaReviewer: meta?.reviewer ?? null,
          metaReviewedAt: meta?.reviewed_at ?? null,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      state.reviewMeta.set(id, {reviewer: '审查员A', reviewed_at: '2026-12-14 10:00'});
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    expected_line = '最后复核：2026-12-14 10:00 · 审查员A'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'metaLine': expected_line,
        'metaHasTarget': True,
        'metaReviewer': '审查员A',
        'metaReviewedAt': '2026-12-14 10:00',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'metaLine': expected_line,
        'metaHasTarget': True,
        'metaReviewer': '审查员A',
        'metaReviewedAt': '2026-12-14 10:00',
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_review_history_timeline():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "const historyList = node('ul', 'review-history-list');" in card_body
    assert 'const history = state.reviewHistory.get(id);' in card_body
    assert "else history.forEach((entry) => historyList.append(node('li', 'mono', reviewHistoryLine(entry))));" in card_body
    line_start = app_js.index('function reviewHistoryLine(')
    line_end = app_js.index('\n  function ', line_start + 1)
    assert "value('time')" in app_js[line_start:line_end]
    assert "value('reviewer')" in app_js[line_start:line_end]
    assert "value('decision')" in app_js[line_start:line_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'reviewHistory' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const historyList = findByClass(card, 'review-history-list');
        const entries = (historyList?.children || []).filter((child) => child.className === 'mono');
        const history = state.reviewHistory.get(id);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          timelineCount: entries.length,
          timelineText: entries[0]?.textContent ?? null,
          historyHasTarget: state.reviewHistory.has(id),
          historyLen: history?.length ?? null,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      state.reviewHistory.set(id, [{time: '2026-12-14 10:00', reviewer: '审查员A', decision: 'confirmed',
        rule_id: 'lg.rule.b', path: 'src/b.py', line: '11'}]);
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    expected_line = '2026-12-14 10:00 · 审查员A · confirmed · lg.rule.b · src/b.py:11'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'timelineCount': 1,
        'timelineText': expected_line,
        'historyHasTarget': True,
        'historyLen': 1,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'timelineCount': 1,
        'timelineText': expected_line,
        'historyHasTarget': True,
        'historyLen': 1,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_evidence_list():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const evidence = Array.isArray(issue.evidence) ? issue.evidence : [];' in card_body
    assert "const evidenceList = node('ul', 'evidence-list');" in card_body
    assert 'evidence.forEach((entry) => {' in card_body
    assert 'evidenceList.append(item);' in card_body
    assert "`证据来源与修复建议 · ${evidence.length} 条证据`" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'evidence' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b',
        evidence: [{rule_id: 'lg.rule.b'}, {rule_id: 'lg.rule.c'}],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const evidenceList = findByClass(card, 'evidence-list');
        const items = evidenceList?.children || [];
        const summary = findByClass(card, 'issue-details')?.children?.[0];
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          evidenceCount: items.length,
          toolLabels: items.map((item) => findByClass(item, 'evidence-tool')?.textContent ?? null),
          summaryText: summary?.textContent || null,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    expected = {
        'evidenceCount': 2,
        'toolLabels': ['审查工具', '审查工具'],
        'summaryText': '证据来源与修复建议 · 2 条证据',
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_highlight_keeps_evidence_location_button():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    loc_start = app_js.index('function locationButton(')
    loc_end = app_js.index('\n  function ', loc_start + 1)
    loc_body = app_js[loc_start:loc_end]
    assert "button.disabled = !path || !Number.isInteger(line) || line < 1;" in loc_body
    assert 'button.dataset.focusKey = `location:${issueId}:${text(location.path)}:${line}:${label || \'\'}`;' in loc_body
    assert "locationButton(location, id, `查看对应证据 · ${text(location.path)}:${text(location.line)}`)" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'locationButton' not in app_js[jump_start:jump_end]
    assert 'location:' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b',
        evidence: [{path: 'src/b.py', line: 11, tool: 'semgrep', raw_ref: 'src/b.py:11', range: [11, 11]}],
        locations: [{path: 'src/b.py', line: 11}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const evidenceKey = `location:${id}:src/b.py:11:查看对应证据 · src/b.py:11`;
        const evidenceBtn = findByFocusKey(card, evidenceKey);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          evidenceBtnExists: Boolean(evidenceBtn),
          evidenceBtnDisabled: evidenceBtn?.disabled,
          evidenceBtnLabel: evidenceBtn?.children?.[0]?.textContent ?? null,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump, cursor: state.selectedIssue};
    ''')
    assert result['jump'] is True
    assert result['cursor'] == 'b' * 32
    expected = {
        'evidenceBtnExists': True,
        'evidenceBtnDisabled': False,
        'evidenceBtnLabel': '查看对应证据 · src/b.py:11',
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_preserves_decision_badge():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const decision = reviewOf(issue);' in card_body
    assert "`复核：${DECISIONS[decision]}`" in card_body
    assert "node('div', 'review-status')" in card_body
    assert "const DECISIONS = { confirmed: '已确认', false_positive: '误报', unreviewed: '待复核' };" in app_js
    review_start = app_js.index('function reviewOf(')
    review_end = app_js.index('\n  function ', review_start + 1)
    assert 'state.reviews' in app_js[review_start:review_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'state.reviews.set' not in jump_body
    assert 'reviewStatusLabel(reviewOf(issue))' in jump_body  # 仅用于播报文案

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const otherId = 'c'.repeat(32);
      const confirmed = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      const pending = {id: otherId, title: 'Finding c', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.c', evidence: [],
        locations: [{path: 'src/c.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [confirmed, pending]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let cards = {};
      renderIssues = () => {
        cards = {confirmed: issueCard(confirmed), pending: issueCard(pending)};
        const focusables = [];
        Object.values(cards).forEach((card) => {
          const collect = (node) => {
            if (node.dataset?.focusKey) focusables.push(node);
            for (const child of node.children || []) collect(child);
          };
          collect(card);
        });
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const decisionLineOf = (card) => {
        const status = findByClass(card, 'review-status');
        const span = (status?.children || []).find((child) => String(child.textContent || '').startsWith('复核：'));
        return span?.textContent || null;
      };
      const selectedOf = (card) => String(card.className).split(' ').includes('selected');
      const snapshot = () => ({
        confirmedLine: decisionLineOf(cards.confirmed),
        pendingLine: decisionLineOf(cards.pending),
        confirmedSelected: selectedOf(cards.confirmed),
        pendingSelected: selectedOf(cards.pending),
        reviewsHasConfirmed: state.reviews.has(id),
        confirmedReviewValue: state.reviews.get(id) ?? null,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      });

      renderIssues();
      state.reviews.set(id, 'confirmed');
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const jumpCursor = state.selectedIssue;
      const afterJump = snapshot();
      // 额外验证：游标直接指向已确认卡时，高亮与「复核：已确认」徽章共存
      state.selectedIssue = id;
      renderIssues();
      const confirmedHighlighted = snapshot();
      return {beforeJump, afterJump, confirmedHighlighted, jump, jumpCursor};
    ''')
    assert result['jump'] is True
    # confirmed 卡不是待复核候选，跳转落到另一条 unreviewed 卡（c）
    assert result['jumpCursor'] == 'c' * 32
    assert result['beforeJump'] == {
        'confirmedLine': '复核：已确认',
        'pendingLine': '复核：待复核',
        'confirmedSelected': False,
        'pendingSelected': False,
        'reviewsHasConfirmed': True,
        'confirmedReviewValue': 'confirmed',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'confirmedLine': '复核：已确认',
        'pendingLine': '复核：待复核',
        'confirmedSelected': False,
        'pendingSelected': True,
        'reviewsHasConfirmed': True,
        'confirmedReviewValue': 'confirmed',
        'focusKey': 'select:' + 'c' * 32,
    }
    assert result['confirmedHighlighted'] == {
        'confirmedLine': '复核：已确认',
        'pendingLine': '复核：待复核',
        'confirmedSelected': True,
        'pendingSelected': False,
        'reviewsHasConfirmed': True,
        'confirmedReviewValue': 'confirmed',
        'focusKey': 'select:' + 'c' * 32,
    }


def test_ui_jump_highlight_keeps_issue_title():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "node('h4', '', text(issue.title, '未命名问题'))" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    jump_body = app_js[jump_start:jump_end]
    assert 'issue.title' in jump_body  # 仅用于播报文案
    assert 'setIssueCopyStatus' in jump_body

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const snapshot = () => {
        const heading = card.children.find((child) => child.tagName === 'H4');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          titleCount: card.children.filter((child) => child.tagName === 'H4').length,
          titleText: heading?.textContent ?? null,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {
        'cardSelected': False,
        'titleCount': 1,
        'titleText': 'Finding b',
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'titleCount': 1,
        'titleText': 'Finding b',
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_highlight_keeps_issue_id_line():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "node('p', 'issue-id mono', [id, text(issue.cwe)].filter(Boolean).join(' / '))" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'issue.cwe' not in app_js[jump_start:jump_end]
    assert 'issue-id' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const snapshot = () => {
        const idLines = card.children.filter((child) => child.className === 'issue-id mono');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          idLineCount: idLines.length,
          idLineText: idLines[0]?.textContent ?? null,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      // 对照：带 cwe 时 ID 行拼接为 `id / cwe`，与高亮无关
      const withCwe = issueCard({...target, cwe: 'CWE-79'});
      const cweLine = withCwe.children.find((child) => child.className === 'issue-id mono');
      return {beforeJump, afterJump, jump, cweLineText: cweLine?.textContent ?? null};
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {
        'cardSelected': False,
        'idLineCount': 1,
        'idLineText': 'b' * 32,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'idLineCount': 1,
        'idLineText': 'b' * 32,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['cweLineText'] == 'b' * 32 + ' / CWE-79'


def test_ui_jump_highlight_and_focus_ring_coexist():
    static_dir = Path(__file__).resolve().parents[1] / 'localguard' / 'static'
    app_js = (static_dir / 'app.js').read_text(encoding='utf-8')
    style_css = (static_dir / 'style.css').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'select.dataset.focusKey = `select:${id}`;' in card_body
    selected_start = style_css.index('.issue-card.selected {')
    selected_rule = style_css[selected_start:style_css.index('}', selected_start)]
    assert 'box-shadow' in selected_rule
    for forbidden in ('.issue-card.selected *:focus', '.issue-card:focus', '.issue-card.selected:focus'):
        assert forbidden not in style_css
    assert ':focus-visible { outline:' in style_css  # 焦点环由通用规则作用于输入元素

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      renderIssues();
      const beforeJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        activeFocusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      };
      const jump = jumpToNextUnreviewed();
      const active = globalThis.document.activeElement;
      const selectControl = card.children[0].children.find((child) => child.className === 'issue-select');
      return {
        beforeJump,
        jump,
        after: {
          cardSelected: String(card.className).split(' ').includes('selected'),
          activeFocusKey: active?.dataset?.focusKey || '',
          activeIsSelectControl: active === selectControl,
          activeFocused: active?.focused === true,
          activeClassName: active?.className || '',
          cursor: state.selectedIssue
        }
      };
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {'cardSelected': False, 'activeFocusKey': ''}
    assert result['after'] == {
        'cardSelected': True,
        'activeFocusKey': 'select:' + 'b' * 32,
        'activeIsSelectControl': True,
        'activeFocused': True,
        'activeClassName': 'issue-select',
        'cursor': 'b' * 32,
    }


def test_ui_jump_highlight_keeps_confidence_badge():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "if (typeof issue.confidence === 'number' && Number.isFinite(issue.confidence)) top.append(node('span', 'issue-confidence', `置信度 ${Math.round(Math.max(0, Math.min(1, issue.confidence)) * 100)}%`));" in card_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'confidence' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', confidence: 0.8, evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const badge = findByClass(card, 'issue-confidence');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          badgeCount: (function count(n) {
            return (n?.className === 'issue-confidence' ? 1 : 0)
              + (n?.children || []).reduce((sum, child) => sum + count(child), 0);
          })(card),
          badgeText: badge?.textContent ?? null,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      // 对照：无 confidence 时徽章不渲染
      const noConfidence = issueCard({...target, confidence: undefined});
      const noBadge = findByClass(noConfidence, 'issue-confidence');
      return {beforeJump, afterJump, jump, noConfidenceBadge: Boolean(noBadge)};
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {
        'cardSelected': False,
        'badgeCount': 1,
        'badgeText': '置信度 80%',
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'badgeCount': 1,
        'badgeText': '置信度 80%',
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['noConfidenceBadge'] is False


def test_ui_jump_highlight_keeps_category_badge():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "node('span', 'issue-category', CATEGORIES[issue.category] || text(issue.category, '未分类'))" in card_body
    assert "const CATEGORIES = { credential_leak: '凭据泄漏', injection: '注入风险', backdoor: '可疑后门', dependency_cve: '依赖漏洞', misconfig: '配置风险', other: '其他风险' };" in app_js
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'category' not in app_js[jump_start:jump_end]
    assert 'CATEGORIES' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'injection', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const categoryText = (node) => {
        const span = (node?.children?.[0]?.children || []).find((child) => child.className === 'issue-category');
        return span?.textContent ?? null;
      };
      const snapshot = () => ({
        cardSelected: String(card.className).split(' ').includes('selected'),
        categoryText: categoryText(card),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      });

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      // 对照：未知 category 回退原始文本；空字符串原样显示；缺失才回退「未分类」；other 映射「其他风险」
      const unknownText = categoryText(issueCard({...target, category: 'novel-category'}));
      const emptyText = categoryText(issueCard({...target, category: ''}));
      const missingText = categoryText(issueCard({...target, category: undefined}));
      const otherText = categoryText(issueCard({...target, category: 'other'}));
      return {beforeJump, afterJump, jump, unknownText, emptyText, missingText, otherText};
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {
        'cardSelected': False,
        'categoryText': '注入风险',
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'categoryText': '注入风险',
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['unknownText'] == 'novel-category'
    assert result['emptyText'] == ''
    assert result['missingText'] == '未分类'
    assert result['otherText'] == '其他风险'


def test_ui_jump_keeps_issue_identity_rule_id():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    # 事实纠偏：问题卡 DOM 不含 rule-id 徽章；规则 ID 由 issueIdentity 驱动，供过滤/搜索/导出使用
    assert 'rule-id' not in card_body
    assert 'issueIdentity' not in card_body
    identity_start = app_js.index('function issueIdentity(')
    identity_end = app_js.index('\n  function ', identity_start + 1)
    identity_body = app_js[identity_start:identity_end]
    assert "text(entry.rule_id || evidence.rule_id || evidenceRule, 'N/A')" in identity_body
    assert "return { rule_id: ruleId, scanner, engine };" in identity_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'issueIdentity' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const hasRuleIdDom = (node) => String(node?.className || '').includes('rule-id')
        || (node?.children || []).some((child) => hasRuleIdDom(child));
      const snapshot = () => ({
        cardSelected: String(card.className).split(' ').includes('selected'),
        ruleId: issueIdentity(target).rule_id,
        cardHasRuleIdDom: hasRuleIdDom(card),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      });

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      const fallbackRuleId = issueIdentity({...target, rule_id: undefined, evidence: []}).rule_id;
      const evidenceFallbackRuleId = issueIdentity({...target, rule_id: undefined,
        evidence: [{rule_id: 'lg.rule.from-evidence'}]}).rule_id;
      return {beforeJump, afterJump, jump, fallbackRuleId, evidenceFallbackRuleId};
    ''')
    assert result['jump'] is True
    assert result['beforeJump'] == {
        'cardSelected': False,
        'ruleId': 'lg.rule.b',
        'cardHasRuleIdDom': False,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'ruleId': 'lg.rule.b',
        'cardHasRuleIdDom': False,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    # text() 对空字符串原样返回，故无 rule_id 且无证据时回退为空串；证据 rule_id 可作次级来源
    assert result['fallbackRuleId'] == ''
    assert result['evidenceFallbackRuleId'] == 'lg.rule.from-evidence'


def test_ui_jump_highlight_keeps_locations():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const locations = locationsOf(issue);' in card_body
    assert "const locationList = node('div', 'issue-locations');" in card_body
    assert 'locations.forEach((location) => locationList.append(locationButton(location, id)));' in card_body
    assert "if (!locations.length) locationList.append(node('p', 'muted', '服务未返回已验证的文件定位。'));" in card_body
    locate_start = app_js.index('function locationsOf(')
    locate_end = app_js.index('\n  function ', locate_start + 1)
    assert 'Array.isArray(issue.locations)' in app_js[locate_start:locate_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'locationsOf' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const allText = (node) => String(node?.textContent || '') + (node?.children || []).map(allText).join(' ');
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const box = findByClass(card, 'issue-locations');
        const text = allText(box);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          locationsBoxExists: Boolean(box),
          hasPath: text.includes('src/b.py'),
          hasLine: text.includes('11'),
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      // 对照：无 locations 时显示回退提示
      const emptyCard = issueCard({...target, locations: []});
      const emptyText = allText(findByClass(emptyCard, 'issue-locations'));
      return {beforeJump, afterJump, jump, emptyFallback: emptyText.includes('服务未返回已验证的文件定位')};
    ''')
    assert result['jump'] is True
    expected = {
        'locationsBoxExists': True,
        'hasPath': True,
        'hasLine': True,
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['emptyFallback'] is True


def test_ui_jump_highlight_keeps_location_button():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert 'const locations = locationsOf(issue);' in card_body
    # 事实纠偏：定位区按钮 label 为空（焦点键末尾冒号后为空），无「查看定位」文案；
    # 「查看对应证据 · ...」是证据区另一类按钮。禁用由 resolvePath/line 驱动，非 changedFiles。
    assert 'locations.forEach((location) => locationList.append(locationButton(location, id)));' in card_body
    assert '查看定位' not in app_js
    loc_start = app_js.index('function locationButton(')
    loc_end = app_js.index('\n  function ', loc_start + 1)
    loc_body = app_js[loc_start:loc_end]
    assert "button.disabled = !path || !Number.isInteger(line) || line < 1;" in loc_body
    assert 'button.dataset.focusKey = `location:${issueId}:${text(location.path)}:${line}:${label || \'\'}`;' in loc_body
    assert 'changedFiles' not in loc_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'locationButton' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      state.changedFiles = new Set();
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const locKey = `location:${id}:src/b.py:11:`;
        const btn = findByFocusKey(card, locKey);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          locBtnExists: Boolean(btn),
          locBtnDisabled: btn?.disabled,
          locBtnText: btn?.children?.[0]?.textContent ?? null,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    expected = {
        'locBtnExists': True,
        'locBtnDisabled': False,
        'locBtnText': 'src/b.py:11',
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_evidence_location_button_ignores_changed_files():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    # 事实纠偏：changedFiles 不参与 locationButton 禁用，只经 isStale 影响过期显示
    assert 'const matching = entry.path ? locations.filter((location) => location.path === entry.path) : locations;' in card_body
    assert "matching.forEach((location) => item.append(locationButton(location, id, `查看对应证据 · ${text(location.path)}:${text(location.line)}`)));" in card_body
    loc_start = app_js.index('function locationButton(')
    loc_end = app_js.index('\n  function ', loc_start + 1)
    loc_body = app_js[loc_start:loc_end]
    assert "button.disabled = !path || !Number.isInteger(line) || line < 1;" in loc_body
    assert 'changedFiles' not in loc_body
    assert 'function isStale(location)' in app_js
    assert 'state.changedFiles.has(path)' in app_js
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'locationButton' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b',
        evidence: [{rule_id: 'lg.rule.b', path: 'src/b.py'}],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set(['C:/repo/src/b.py']);
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const key = `location:${id}:src/b.py:11:查看对应证据 · src/b.py:11`;
        const btn = findByFocusKey(card, key);
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          evidenceLocExists: Boolean(btn),
          evidenceLocDisabled: btn?.disabled,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    expected = {
        'evidenceLocExists': True,
        'evidenceLocDisabled': False,
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_keeps_stale_location_note():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    # 事实纠偏：无「文件已变化」字样；过期标记是卡片级 p.stale-note
    assert "if (issue.stale || locations.some(isStale)) card.append(node('p', 'stale-note', '定位已过期：文件内容可能已变化，请重新审查后确认。'));" in card_body
    assert '文件已变化' not in app_js
    stale_start = app_js.index('function isStale(')
    stale_end = app_js.index('\n  function ', stale_start + 1)
    stale_body = app_js[stale_start:stale_end]
    assert 'const path = resolvePath(state.audit?.root, location.path);' in stale_body
    assert 'state.changedFiles.has(path)' in stale_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'changedFiles' not in app_js[jump_start:jump_end]
    assert 'isStale' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const note = findByClass(card, 'stale-note');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          staleNote: note?.textContent ?? null,
          staleHasPath: state.changedFiles.has('C:/repo/src/b.py'),
          staleSize: state.changedFiles.size,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      // isStale 比较 resolvePath 结果（绝对路径），非用户示例的相对路径
      state.changedFiles.add('C:/repo/src/b.py');
      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    stale_text = '定位已过期：文件内容可能已变化，请重新审查后确认。'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'staleNote': stale_text,
        'staleHasPath': True,
        'staleSize': 1,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'staleNote': stale_text,
        'staleHasPath': True,
        'staleSize': 1,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_keeps_issue_stale_flag():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "if (issue.stale || locations.some(isStale)) card.append(node('p', 'stale-note', '定位已过期：文件内容可能已变化，请重新审查后确认。'));" in card_body
    stale_start = app_js.index('function isStale(')
    stale_end = app_js.index('\n  function ', stale_start + 1)
    assert 'location.stale ||' in app_js[stale_start:stale_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'stale' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', stale: true, evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();  // 空：过期完全由 issue.stale 驱动
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const note = findByClass(card, 'stale-note');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          staleNote: note?.textContent ?? null,
          issueStale: target.stale,
          changedSize: state.changedFiles.size,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    stale_text = '定位已过期：文件内容可能已变化，请重新审查后确认。'
    assert result['beforeJump'] == {
        'cardSelected': False,
        'staleNote': stale_text,
        'issueStale': True,
        'changedSize': 0,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        'cardSelected': True,
        'staleNote': stale_text,
        'issueStale': True,
        'changedSize': 0,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_stale_location_button_stays_enabled():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    card_body = app_js[card_start:card_end]
    assert "state.selectedIssue === id ? ' selected' : ''" in card_body
    assert "if (issue.stale || locations.some(isStale)) card.append(node('p', 'stale-note', '定位已过期：文件内容可能已变化，请重新审查后确认。'));" in card_body
    # 事实纠偏：locationButton 禁用不含 isStale——过期定位按钮仍可用，点击展示实时内容并给过期警告
    loc_start = app_js.index('function locationButton(')
    loc_end = app_js.index('\n  function ', loc_start + 1)
    loc_body = app_js[loc_start:loc_end]
    assert "button.disabled = !path || !Number.isInteger(line) || line < 1;" in loc_body
    assert 'isStale' not in loc_body
    assert '当前显示实时内容' in app_js
    stale_start = app_js.index('function isStale(')
    stale_end = app_js.index('\n  function ', stale_start + 1)
    assert 'location.stale ||' in app_js[stale_start:stale_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'isStale' not in app_js[jump_start:jump_end]

    result = run_ui('''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) {
            elements[id] = makeElement(id);
            elements[id].id = id;
          }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11', stale: true}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      const list = document.getElementById('issues-list');
      let card = null;
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        const collect = (node) => {
          if (node.dataset?.focusKey) focusables.push(node);
          for (const child of node.children || []) collect(child);
        };
        collect(card);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const findByClass = (node, className) => {
        if (!node || typeof node !== 'object') return null;
        if (node.className === className) return node;
        for (const child of node.children || []) {
          const found = findByClass(child, className);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => {
        const key = `location:${id}:src/b.py:11:`;
        const btn = findByFocusKey(card, key);
        const note = findByClass(card, 'stale-note');
        return {
          cardSelected: String(card.className).split(' ').includes('selected'),
          locBtnExists: Boolean(btn),
          locBtnDisabled: btn?.disabled,
          staleNote: note?.textContent ?? null,
          cursor: state.selectedIssue,
          focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
        };
      };

      renderIssues();
      const beforeJump = snapshot();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      return {beforeJump, afterJump, jump};
    ''')
    assert result['jump'] is True
    stale_text = '定位已过期：文件内容可能已变化，请重新审查后确认。'
    expected = {
        'locBtnExists': True,
        'locBtnDisabled': False,  # 过期不禁用：按钮仍可点击查看实时内容
        'staleNote': stale_text,
    }
    assert result['beforeJump'] == {
        **expected,
        'cardSelected': False,
        'cursor': '',
        'focusKey': '',
    }
    assert result['afterJump'] == {
        **expected,
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }


def test_ui_jump_stale_location_click_warning_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    card_start = app_js.index('function issueCard(')
    card_end = app_js.index('\n  function ', card_start + 1)
    assert "state.selectedIssue === id ? ' selected' : ''" in app_js[card_start:card_end]
    loc_start = app_js.index('function locationButton(')
    loc_end = app_js.index('\n  function ', loc_start + 1)
    assert 'openFile(path, line, currentLocation || location);' in app_js[loc_start:loc_end]
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "const stale = location?.stale || data.stale || state.changedFiles.has(resolved);" in file_body
    assert "if (stale) warnings.push('定位已过期或文件自上次读取后已变化。当前显示实时内容，请重新审查以验证证据。');" in file_body
    assert "$('preview-warning').textContent = warnings.join(' ');" in file_body
    assert "$('preview-warning').hidden = !warnings.length;" in file_body
    assert 'if (stale) renderIssues();' in file_body
    assert 'openStaleLocation' not in app_js
    assert 'source-panel' not in app_js
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'warning' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11', stale: true}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // 无 hash 且 stale=false 的服务数据：stale 仅来自 location.stale，click 不会新增 changedFiles
      tool = async (name, args) => {
        if (name === 'view_file') return {lines: ['x = 1'], total_lines: 1, truncated: false};
        return {};
      };
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const jumpSnapshot = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      const staleBeforeClick = Boolean(target.locations[0].stale);
      return Promise.all((btn.listeners.click || []).map((listener) => listener())).then(() => {
        const warning = document.getElementById('preview-warning');
        return {
          jump,
          jumpSnapshot,
          warningText: warning.textContent,
          warningHidden: warning.hidden,
          changedSize: state.changedFiles.size,
          staleBeforeClick: staleBeforeClick,
          staleAfterClick: Boolean(target.locations[0].stale)
        };
      });
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['jumpSnapshot'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['warningText'] == '定位已过期或文件自上次读取后已变化。当前显示实时内容，请重新审查以验证证据。'
    assert result['warningHidden'] is False
    assert result['changedSize'] == 0
    assert result['staleBeforeClick'] is True, repr(result)
    assert result['staleAfterClick'] is True


def test_ui_jump_truncated_preview_warning_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "if (data.truncated) warnings.push('当前预览已截断，可通过翻页继续读取。');" in file_body
    assert "$('preview-warning').textContent = warnings.join(' ');" in file_body
    assert "$('preview-warning').hidden = !warnings.length;" in file_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'warning' not in app_js[jump_start:jump_end]
    assert 'truncated' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // mock request 返回 truncated 数据，模拟点击后的预览读取
      request = async () => ({data: {lines: ['x = 1'], total_lines: 1, truncated: true}});
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const jumpSnapshot = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || ''
      };
      // 跳转本身不预览：警告区仍为初始态
      const beforeClickWarning = document.getElementById('preview-warning').textContent;
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      return Promise.all((btn.listeners.click || []).map((listener) => listener())).then(() => {
        const warning = document.getElementById('preview-warning');
        return {
          jump,
          jumpSnapshot,
          beforeClickWarning: beforeClickWarning,
          warningText: warning.textContent,
          warningHidden: warning.hidden,
          cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
        };
      });
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['jumpSnapshot'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
    }
    assert result['beforeClickWarning'] == ''
    assert result['warningText'] == '当前预览已截断，可通过翻页继续读取。'
    assert result['warningHidden'] is False
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_file_meta_warning_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "$('file-meta').textContent = '读取中';" in file_body
    assert "$('file-meta').textContent = `${data.total_lines} 行 · 只读`;" in file_body
    assert "$('file-meta').textContent = '只读';" in app_js  # 初始值
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'file-meta' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('file-meta').textContent = '只读';  // 初始态
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // mock request 返回 total_lines:42
      request = async () => ({data: {lines: ['x = 1'], total_lines: 42, truncated: false}});
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || '',
        fileMeta: document.getElementById('file-meta').textContent
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      return Promise.all((btn.listeners.click || []).map((listener) => listener())).then(() => ({
        jump,
        afterJump,
        fileMetaAfterClick: document.getElementById('file-meta').textContent,
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
        'fileMeta': '只读',  # 跳转不更新 #file-meta
    }
    assert result['fileMetaAfterClick'] == '42 行 · 只读'
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_source_hash_warning_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "$('source-hash').textContent = data.hash ? `HASH ${text(data.hash).slice(0, 16)}` : '服务未返回内容哈希';" in file_body
    assert "$('source-hash').title = text(data.hash);" in file_body
    assert "$('source-hash').textContent = '文件内容仅从本地工具读取';" in app_js  # 初始值
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'source-hash' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('source-hash').textContent = '文件内容仅从本地工具读取';  // 初始态
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // mock request 返回 hash；fileHashes 初始为空，不会触发 changedFiles.add
      request = async () => ({data: {lines: ['x = 1'], total_lines: 1, truncated: false,
        hash: 'a1b2c3d4e5f6a7b8'}});
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || '',
        sourceHash: document.getElementById('source-hash').textContent
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      return Promise.all((btn.listeners.click || []).map((listener) => listener())).then(() => {
        const hashEl = document.getElementById('source-hash');
        return {
          jump,
          afterJump,
          sourceHashAfterClick: hashEl.textContent,
          sourceHashTitle: hashEl.title,
          cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
        };
      });
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
        'sourceHash': '文件内容仅从本地工具读取',  # 跳转不更新 #source-hash
    }
    # 16 位 hash 经 slice(0,16) 完整保留（用户描述的期望值少算一位）
    assert result['sourceHashAfterClick'] == 'HASH a1b2c3d4e5f6a7b8'
    assert result['sourceHashTitle'] == 'a1b2c3d4e5f6a7b8'
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_source_panel_failure_state_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "$('file-meta').textContent = '读取失败';" in file_body
    assert "$('source-hash').textContent = '未获取到文件内容';" in file_body
    assert '} catch (error) {' in file_body
    assert "$('file-meta').textContent = '只读';" in app_js  # 初始值
    assert "$('source-hash').textContent = '文件内容仅从本地工具读取';" in app_js
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert '读取失败' not in app_js[jump_start:jump_end]
    assert '未获取到文件内容' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('file-meta').textContent = '只读';  // 初始态
      document.getElementById('source-hash').textContent = '文件内容仅从本地工具读取';
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      readable = (error) => String(error?.message || error);
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // mock request 抛错：触发 openFile 的 catch 失败态
      request = async () => { throw new Error('view_file failed'); };
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        focusKey: globalThis.document.activeElement?.dataset?.focusKey || '',
        fileMeta: document.getElementById('file-meta').textContent,
        sourceHash: document.getElementById('source-hash').textContent
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      return Promise.all((btn.listeners.click || []).map((listener) => listener())).then(() => ({
        jump,
        afterJump,
        fileMetaAfterClick: document.getElementById('file-meta').textContent,
        sourceHashAfterClick: document.getElementById('source-hash').textContent,
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'focusKey': 'select:' + 'b' * 32,
        'fileMeta': '只读',  # 跳转不更新
        'sourceHash': '文件内容仅从本地工具读取',  # 跳转不更新
    }
    assert result['fileMetaAfterClick'] == '读取失败'
    assert result['sourceHashAfterClick'] == '未获取到文件内容'
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_source_panel_loading_state_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "$('code-preview').setAttribute('aria-busy', 'true');" in file_body
    assert "$('file-meta').textContent = '读取中';" in file_body
    assert "$('code-preview').setAttribute('aria-busy', 'false');" in file_body
    assert 'state.previewBusy = false;' in file_body
    assert "if (epoch === state.previewEpoch)" in file_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert '读取中' not in app_js[jump_start:jump_end]
    assert 'aria-busy' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('file-meta').textContent = '只读';
      document.getElementById('code-preview').setAttribute('aria-busy', 'false');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // 延迟 promise：先观察加载态，再 resolve 观察完成态
      let resolveRequest;
      request = () => new Promise((resolve) => { resolveRequest = resolve; });
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const snapshot = () => ({
        cardSelected: String(card.className).split(' ').includes('selected'),
        fileMeta: document.getElementById('file-meta').textContent,
        ariaBusy: document.getElementById('code-preview').getAttribute('aria-busy'),
        cursor: state.selectedIssue
      });

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = snapshot();
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      for (const listener of (btn.listeners.click || [])) listener();
      // click 同步触发 openFile 至第一个 await：加载态已写入
      const loading = snapshot();
      resolveRequest({data: {lines: ['x = 1'], total_lines: 42, truncated: false}});
      // 等待 openFile 完成 finally 清理（多个微任务）
      return Promise.resolve().then(() => Promise.resolve()).then(() => Promise.resolve()).then(() => {
        return {jump, afterJump, loading, done: snapshot()};
      });
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'fileMeta': '只读',
        'ariaBusy': 'false',
        'cursor': 'b' * 32,
    }
    assert result['loading']['fileMeta'] == '读取中'
    assert result['loading']['ariaBusy'] == 'true'
    assert result['loading']['cardSelected'] is True
    assert result['done'] == {
        'cardSelected': True,
        'fileMeta': '42 行 · 只读',
        'ariaBusy': 'false',
        'cursor': 'b' * 32,
    }


def test_ui_jump_pagination_state_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    page_start = app_js.index('function renderPagination(')
    page_end = app_js.index('\n  function ', page_start + 1)
    page_body = app_js[page_start:page_end]
    assert "$('preview-pagination').hidden = !preview || !preview.total_lines;" in page_body
    assert "$('next-page').disabled = state.previewBusy || end >= preview.total_lines;" in page_body
    # 翻页绑定在启动区（run_ui 截断之后），静态断言存在即可
    assert "$('next-page').addEventListener('click', () => {" in app_js
    assert 'openFile(preview.path, preview.targetLine, preview.location, end + 1);' in app_js
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    assert 'renderPagination();' in app_js[file_start:file_end]
    assert 'state.preview = { ...data, path: resolved, targetLine, location, requestedStart: start };' in app_js[file_start:file_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'preview-pagination' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('preview-pagination').hidden = true;  // 初始隐藏
      const jumpForm = document.getElementById('jump-form');
      jumpForm.querySelector = () => makeElement('button');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = (data) => {
        document.getElementById('code-preview').textContent = data.lines.join('\n');
      };
      // request 按 pageStart 返回不同页数据（start_line/end_line/truncated/total_lines）
      const requestArgs = [];
      tool = async (name, args) => {
        const start = args.start_line;
        requestArgs.push({name, start});
        if (start <= 1) return {lines: ['page1 line'], total_lines: 400, truncated: true,
          start_line: 1, end_line: 200};
        return {lines: ['page2 line'], total_lines: 400, truncated: true,
          start_line: 201, end_line: 400};
      };
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
      const snap = () => ({
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        paginationHidden: document.getElementById('preview-pagination').hidden,
        nextDisabled: document.getElementById('next-page').disabled,
        pageRange: document.getElementById('page-range').textContent,
        codeText: document.getElementById('code-preview').textContent
      });

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = snap();
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      for (const listener of (btn.listeners.click || [])) listener();
      return settle().then(() => {
        const afterOpen = snap();
        // 启动区绑定不在 run_ui 截断范围内，按真实源码复刻 next-page click 逻辑
        const nextPage = document.getElementById('next-page');
        nextPage.addEventListener('click', () => {
          const preview = state.preview;
          if (!preview || state.previewBusy) return;
          const end = Number(preview.end_line) || Math.min(preview.total_lines, preview.requestedStart + 200 - 1);
          openFile(preview.path, preview.targetLine, preview.location, end + 1);
        });
        for (const listener of (nextPage.listeners.click || [])) listener();
        return settle().then(() => ({jump, afterJump, afterOpen, afterNext: snap()}));
      });
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump']['cardSelected'] is True
    assert result['afterJump']['cursor'] == 'b' * 32
    assert result['afterJump']['paginationHidden'] is True  # 跳转不产生分页
    assert result['afterOpen']['paginationHidden'] is False  # 点击后分页显示
    assert result['afterOpen']['nextDisabled'] is False
    assert result['afterOpen']['pageRange'] == '1–200 / 400'
    assert result['afterOpen']['codeText'] == 'page1 line'
    assert result['afterNext']['pageRange'] == '201–400 / 400'  # 翻到第二页
    assert result['afterNext']['codeText'] == 'page2 line'
    assert result['afterNext']['cardSelected'] is True
    assert result['afterNext']['cursor'] == 'b' * 32


def test_ui_jump_tree_render_state_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    # 事实纠偏：无 #tree-panel；树渲染到 #file-tree，数据来自 state.treeEntries
    assert 'tree-panel' not in app_js
    assert "$('file-tree').replaceChildren" in app_js
    tree_start = app_js.index('function renderTree(')
    tree_end = app_js.index('\n  function ', tree_start + 1)
    tree_body = app_js[tree_start:tree_end]
    assert 'state.treeEntries.forEach' in tree_body
    assert "state.preview?.path === path ? ' active' : ''" in tree_body
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    assert 'renderTree();' in app_js[file_start:file_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'renderTree' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        style: {setProperty(name, value) { this[name] = value; }},
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      const jumpForm = document.getElementById('jump-form');
      jumpForm.querySelector = () => makeElement('button');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.treeRoot = 'C:/repo';
      state.treeEntries = [{path: 'src/b.py', name: 'b.py', type: 'file', depth: 1}];
      state.collapsedFolders = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      tool = async () => ({lines: ['x = 1'], total_lines: 1, truncated: false});
      // 用真实 renderTree：跟踪调用次数与生成的树条目
      const realRenderTree = renderTree;
      let treeRenders = 0;
      renderTree = () => { treeRenders += 1; realRenderTree(); };
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const treeEntries = () => {
        const tree = document.getElementById('file-tree');
        return (tree.children[0]?.children || []).map((li) => ({
          className: li.children[0]?.className,
          text: li.children[0]?.children?.[1]?.textContent
        }));
      };
      const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

      renderIssues();
      const beforeJump = {treeRenders, entries: treeEntries()};
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        treeRenders: treeRenders
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      for (const listener of (btn.listeners.click || [])) listener();
      return settle().then(() => ({
        jump, beforeJump, afterJump,
        afterClick: {treeRenders: treeRenders, entries: treeEntries()},
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['beforeJump'] == {'treeRenders': 0, 'entries': []}
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'treeRenders': 0,  # 跳转不渲染树
    }
    assert result['afterClick']['treeRenders'] == 1  # 点击后 openFile 调 renderTree
    assert result['afterClick']['entries'] == [
        {'className': 'tree-entry file active', 'text': 'b.py'},
    ]
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_tree_entry_click_navigation_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    tree_start = app_js.index('function renderTree(')
    tree_end = app_js.index('\n  function ', tree_start + 1)
    tree_body = app_js[tree_start:tree_end]
    assert 'button.dataset.path = path;' in tree_body
    assert "button.addEventListener('click', () => {" in tree_body
    assert '} else openFile(path);  // browse without marking line 1 as a location' in tree_body
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    assert "$('file-path').textContent = relativePath(resolved);" in app_js[file_start:file_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'renderTree' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        style: {setProperty(name, value) { this[name] = value; }},
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('jump-form').querySelector = () => makeElement('button');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.treeRoot = 'C:/repo';
      state.treeEntries = [{path: 'src/b.py', name: 'b.py', type: 'file', depth: 1}];
      state.collapsedFolders = new Set();
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      relativePath = (value) => value;
      samePath = (a, b) => a === b;
      renderCode = () => {};
      renderPagination = () => {};
      tool = async () => ({lines: ['x = 1'], total_lines: 1, truncated: false});
      const realRenderTree = renderTree;
      let treeRenders = 0;
      renderTree = () => { treeRenders += 1; realRenderTree(); };
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

      renderIssues();
      // 树在跳转前已渲染（审计加载时），记录基线；跳转本身不渲染树
      renderTree();
      const rendersBeforeJump = treeRenders;
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        treeRenders: treeRenders - rendersBeforeJump
      };
      // 取真实树条目按钮（dataset.path 为 resolvePath 绝对路径）
      const tree = document.getElementById('file-tree');
      const entry = tree.children[0].children[0].children[0];
      const clickedPath = entry.dataset.path;
      for (const listener of (entry.listeners.click || [])) listener();
      return settle().then(() => ({
        jump, afterJump, clickedPath,
        filePath: document.getElementById('file-path').textContent,
        fileMeta: document.getElementById('file-meta').textContent,
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected'),
        cursorAfterClick: state.selectedIssue
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'treeRenders': 0,  # 跳转不渲染树
    }
    assert result['clickedPath'] == 'C:/repo/src/b.py'
    # relativePath 在沙箱中 mock 为恒等，故 #file-path 显示 resolved 绝对路径
    assert result['filePath'] == 'C:/repo/src/b.py'  # openFile 导航到树条目路径
    assert result['fileMeta'] == '1 行 · 只读'
    assert result['cardSelectedAfterClick'] is True
    assert result['cursorAfterClick'] == 'b' * 32


def test_ui_jump_file_path_display_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    # 事实纠偏：初始值「尚未选择文件」，openFile 更新为 relativePath(resolved)
    assert "$('file-path').textContent = '尚未选择文件';" in app_js
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    file_body = app_js[file_start:file_end]
    assert "$('file-path').textContent = relativePath(resolved);" in file_body
    assert "$('file-path').title = resolved;" in file_body
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'file-path' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        style: {setProperty(name, value) { this[name] = value; }},
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      document.getElementById('file-path').textContent = '尚未选择文件';  // 初始态
      document.getElementById('jump-form').querySelector = () => makeElement('button');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      // 不覆盖 relativePath / resolvePath / absolutePath：使用真实实现
      renderCode = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      tool = async () => ({lines: ['x = 1'], total_lines: 1, truncated: false});
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        filePath: document.getElementById('file-path').textContent
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      for (const listener of (btn.listeners.click || [])) listener();
      return settle().then(() => ({
        jump, afterJump,
        filePathAfterClick: document.getElementById('file-path').textContent,
        filePathTitle: document.getElementById('file-path').title,
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'filePath': '尚未选择文件',  # 跳转不更新 #file-path
    }
    assert result['filePathAfterClick'] == 'src/b.py'  # 真实 relativePath 相对化
    assert result['filePathTitle'] == 'C:/repo/src/b.py'
    assert result['cardSelectedAfterClick'] is True


def test_ui_jump_code_preview_render_isolation():
    app_js = (Path(__file__).resolve().parents[1] / 'localguard' / 'static' / 'app.js').read_text(encoding='utf-8')

    code_start = app_js.index('function renderCode(')
    code_end = app_js.index('\n  function ', code_start + 1)
    code_body = app_js[code_start:code_end]
    # 事实纠偏：data.lines 是 [{line, text, tokens?}]，非字符串数组
    assert "data.lines.forEach((line) => {" in code_body
    assert "if (!line || !Number.isInteger(line.line) || line.line < 1 || line.line > data.total_lines || seen.has(line.line)) return;" in code_body
    assert "const container = node('div', 'code-lines');" in code_body
    assert "const number = node('span', 'line-number', line.line);" in code_body
    assert "appendTokens(code, line);" in code_body
    assert "const source = text(line.text);" in app_js
    file_start = app_js.index('async function openFile(')
    file_end = app_js.index('\n  async function ', file_start + 1) if '\n  async function ' in app_js[file_start+1:] else len(app_js)
    assert 'renderCode(data, targetLine, pageStart !== null);' in app_js[file_start:file_end]
    jump_start = app_js.index('function jumpToNextUnreviewed(')
    jump_end = app_js.index('\n  function ', jump_start + 1)
    assert 'renderCode' not in app_js[jump_start:jump_end]

    result = run_ui(r'''
      const elements = {};
      const makeElement = (tag = '') => ({
        tagName: tag.toUpperCase(), tag, id: '', className: '', textContent: '', value: '',
        hidden: false, disabled: false, checked: false, indeterminate: false, type: '', title: '',
        rows: 0, maxLength: 0, htmlFor: '', open: false, focused: false, scrollTop: 0, scrollLeft: 0,
        dataset: {}, attrs: {}, children: [], listeners: {}, options: [], isContentEditable: false,
        style: {setProperty(name, value) { this[name] = value; }},
        classList: {add() {}, remove() {}, toggle() {}, contains() { return false; }},
        append(...children) { this.children.push(...children); },
        replaceChildren(...children) { this.children = children; },
        addEventListener(type, listener) { (this.listeners[type] ||= []).push(listener); },
        closest() { return null; },
        querySelectorAll: () => [],
        focus(options) { this.focused = true; this.focusOptions = options; globalThis.document.activeElement = this; },
        scrollIntoView(options) { this.scrollOptions = options; },
        setAttribute(name, value) { this.attrs[name] = String(value); },
        getAttribute(name) { return this.attrs[name]; }
      });
      globalThis.document = {
        activeElement: null,
        getElementById: (id) => {
          if (!elements[id]) { elements[id] = makeElement(id); elements[id].id = id; }
          return elements[id];
        },
        createElement: (tag) => makeElement(tag),
        querySelectorAll: () => []
      };
      globalThis.requestAnimationFrame = (fn) => fn();  // 同步执行，便于断言
      document.getElementById('jump-form').querySelector = () => makeElement('button');
      const id = 'b'.repeat(32);
      const target = {id, title: 'Finding b', severity: 'high', review_status: 'unreviewed',
        category: 'other', rule_id: 'lg.rule.b', evidence: [],
        locations: [{path: 'src/b.py', line: '11'}]};
      state.ready = true;
      state.reviews = new Map();
      state.reviewNotes = new Map();
      state.reviewMeta = new Map();
      state.reviewHistory = new Map();
      state.reviewHistoryLoading = new Set();
      state.noteDrafts = new Map();
      state.expandedIssues = new Set();
      state.selectedIssue = '';
      state.selectedIssues = new Set();
      state.reviewPending = new Set();
      state.reviewErrors = new Map();
      state.batchReviewing = false;
      state.issueGroupMode = 'flat';
      state.issueCollapsedGroups = new Set();
      state.changedFiles = new Set();
      state.fileHashes = new Map();
      state.previewEpoch = 0;
      state.previewBusy = false;
      state.audit = {audit_id: 'audit-1', root: 'C:/repo', status: 'completed', issues: [target]};
      issues = () => state.audit.issues;
      visibleIssues = () => state.audit.issues;
      isActive = () => false;
      issueGroupMode = () => 'flat';
      announce = () => {};
      loadReviewHistory = () => {};
      alertIn = () => {};
      renderPagination = () => {};
      renderTree = () => {};
      // 真实 {line, text} 结构；不 mock renderCode/appendTokens
      tool = async () => ({lines: [{line: 1, text: 'x = 1'}, {line: 2, text: 'y = 2'}], total_lines: 2, truncated: false});
      const list = document.getElementById('issues-list');
      let card = null;
      const collect = (node, focusables) => {
        if (node.dataset?.focusKey) focusables.push(node);
        for (const child of node.children || []) collect(child, focusables);
      };
      renderIssues = () => {
        card = issueCard(target);
        const focusables = [];
        collect(card, focusables);
        list.querySelectorAll = (selector) => selector === '[data-focus-key]' ? focusables : [];
      };
      const findByFocusKey = (node, key) => {
        if (!node || typeof node !== 'object') return null;
        if (node.dataset?.focusKey === key) return node;
        for (const child of node.children || []) {
          const found = findByFocusKey(child, key);
          if (found) return found;
        }
        return null;
      };
      const codeSnapshot = () => {
        const preview = document.getElementById('code-preview');
        const root = preview.children[0];
        return {
          rootClass: root?.className || null,
          text: (root?.children || []).map((row) => row.children.map((c) => c.children.map((t) => t.textContent).join('')).join('')).join('|')
        };
      };

      // 初始占位（启动区 reset 逻辑不在 run_ui 截断内，手动建立）
      const initialPlaceholder = document.createElement('div');
      initialPlaceholder.className = 'empty-state preview-empty';
      document.getElementById('code-preview').replaceChildren(initialPlaceholder);

      renderIssues();
      const jump = jumpToNextUnreviewed();
      const afterJump = {
        cardSelected: String(card.className).split(' ').includes('selected'),
        cursor: state.selectedIssue,
        code: codeSnapshot()
      };
      const key = `location:${id}:src/b.py:11:`;
      const btn = findByFocusKey(card, key);
      for (const listener of (btn.listeners.click || [])) listener();
      return new Promise((resolve) => setTimeout(resolve, 0)).then(() => ({
        jump, afterJump,
        codeAfterClick: codeSnapshot(),
        cardSelectedAfterClick: String(card.className).split(' ').includes('selected')
      }));
    ''', real_timers=True)
    assert result['jump'] is True
    assert result['afterJump'] == {
        'cardSelected': True,
        'cursor': 'b' * 32,
        'code': {
            'rootClass': 'empty-state preview-empty',
            'text': '',
        },
    }
    assert result['codeAfterClick'] == {
        'rootClass': 'code-lines',
        'text': 'x = 1|y = 2',  # 两行代码内容（行号 span 无子节点，snapshot 只取文本）
    }
    assert result['cardSelectedAfterClick'] is True
