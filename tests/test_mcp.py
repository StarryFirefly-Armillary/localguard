import hashlib
import json
from pathlib import Path
import sqlite3
import sys

import pytest
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import Implementation

from localguard.config import Config
from localguard.registry import ToolRegistry
from localguard.schemas import TOOLS


@pytest.mark.anyio
async def test_real_stdio_discovery_errors_queue_poll_and_schema(tmp_path):
    repo = tmp_path/'repo'
    repo.mkdir()
    source = repo/'evidence.txt'
    source.write_text('hello\nsecond line\n')
    config = tmp_path/'config.json'
    config.write_text(json.dumps({'allowed_roots':[str(repo)],'data_dir':str(tmp_path/'state'),'model_tier':'rules'}))
    params = StdioServerParameters(command=sys.executable,args=['-m','localguard','--config',str(config),'mcp'],
                                  env={'PYTHONPATH':str(Path(__file__).resolve().parents[1])})
    async with stdio_client(params) as (read,write):
        async with ClientSession(read,write,client_info=Implementation(name='LocalGuard protocol integration test',version='1.0')) as client:
            await client.initialize()
            listing = await client.list_tools()
            discovered = {tool.name:tool for tool in listing.tools}
            assert set(discovered)=={name for name,t in TOOLS.items() if t['exposed']}
            for name,tool in discovered.items():
                assert tool.inputSchema==TOOLS[name]['inputSchema']
                assert tool.outputSchema==TOOLS[name]['outputSchema']
            doctor = await client.call_tool('doctor',{})
            assert not doctor.isError
            assert doctor.structuredContent['write_status']=='unknown'
            assert doctor.structuredContent['write_probe'] is None
            assert doctor.structuredContent['database']['integrity_check']['scope']=='base_file_only'
            assert doctor.structuredContent['model']['started'] is False
            rejected_doctor = await client.call_tool('doctor',{'unexpected':1})
            assert rejected_doctor.isError
            assert 'Traceback' not in rejected_doctor.content[0].text
            result = await client.call_tool('view_file',{'path':str(source),'start_line':2,'end_line':2})
            assert not result.isError
            assert result.structuredContent['lines'][0]['line']==2
            rejected = await client.call_tool('run_scanner',{'target':str(repo),'scanner':'cmd.exe'})
            assert rejected.isError
            assert 'Traceback' not in rejected.content[0].text
            unavailable = await client.call_tool('run_scanner', {'target':str(repo),'scanner':'pip-audit'})
            assert unavailable.isError
            assert unavailable.structuredContent['status'] == 'unavailable'
            assert 'Traceback' not in unavailable.content[0].text
            queued = await client.call_tool('audit_repository',{'target':str(repo),'depth':'quick','scanners':['patterns'],'include_dependencies':False})
            assert not queued.isError
            assert queued.structuredContent['status']=='queued'
            assert queued.structuredContent['issues']==[]
            audit_id = queued.structuredContent['audit_id']
            for _ in range(10):
                status = await client.call_tool('get_audit_status',{'audit_id':audit_id,'wait_seconds':2})
                assert not status.isError
                if status.structuredContent['status'] in ('completed','failed'):
                    break
            assert status.structuredContent['status']=='completed',status
            assert status.structuredContent['progress']==100
            assert 'locations_validation' in status.structuredContent['completed_modules']


def test_compare_audits_tool_schema_is_metadata_only():
    definition = TOOLS['compare_audits']
    assert definition['exposed'] is True
    assert definition['inputSchema']['additionalProperties'] is False
    assert definition['inputSchema']['required'] == ['base_audit_id', 'current_audit_id']
    output = definition['outputSchema']
    assert output['additionalProperties'] is False
    assert set(output['properties']) == {'added', 'removed', 'unchanged'}
    finding = output['properties']['added']['properties']['issues']['items']
    assert finding['additionalProperties'] is False
    assert set(finding['properties']) == {
        'issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status',
        'base_review_status', 'current_review_status'}
    assert finding['required'] == [
        'issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status']
    assert 'base_review_status' not in finding['required']
    assert 'current_review_status' not in finding['required']


def test_doctor_tool_schema_describes_readonly_probe_guidance():
    definition = TOOLS['doctor']
    assert definition['exposed'] is True
    assert 'write_status=unknown' in definition['description']
    assert 'scope=base_file_only' in definition['description']
    assert 'ignores_uncheckpointed_wal=true' in definition['description']
    assert '--probe-write' in definition['description']
    assert definition['inputSchema']['additionalProperties'] is False
    assert definition['outputSchema']['properties']['write_status']['enum'] == ['unknown']
    integrity = definition['outputSchema']['properties']['database']['properties']['integrity_check']
    assert integrity['properties']['scope']['enum'] == ['base_file_only']
    assert 'scope' in integrity['required']
    assert 'ignores_uncheckpointed_wal' in integrity['required']


@pytest.mark.anyio
async def test_doctor_call_is_readonly_without_model_or_database_writes(tmp_path, monkeypatch):
    repo = tmp_path / 'repo'
    repo.mkdir()
    data_dir = tmp_path / 'state'
    config = Config(allowed_roots=[repo], data_dir=data_dir, model_tier='rules')
    registry = ToolRegistry(config)

    def forbidden_model():
        raise AssertionError('doctor must not start the model')

    monkeypatch.setattr(registry, 'get_model', forbidden_model)

    tracked = [data_dir / name for name in ('state.sqlite3', 'state.sqlite3-wal', 'state.sqlite3-shm')]

    def snapshot():
        result = {}
        for path in tracked:
            if not path.exists():
                result[path.name] = None
                continue
            info = path.stat()
            result[path.name] = (info.st_size, info.st_mtime_ns,
                                 hashlib.sha256(path.read_bytes()).hexdigest())
        return result

    before = snapshot()
    result = await registry.call('doctor', {}, 'session', 'test')
    assert result['isError'] is False
    assert result['data']['write_status'] == 'unknown'
    assert result['data']['write_probe'] is None
    assert result['data']['model']['started'] is False
    assert 'system temporary working directory' in result['data']['writable_hint']
    assert registry.model is None
    assert snapshot() == before
    assert not list(data_dir.glob('.localguard-doctor-*'))

    with sqlite3.connect(data_dir / 'state.sqlite3') as db:
        logged = '\n'.join(str(row[0]) for row in db.execute('SELECT payload FROM logs'))
    assert 'doctor' not in logged
    await registry.close()


@pytest.mark.anyio
async def test_compare_audits_tool_ownership_target_duplicate_and_shape(tmp_path):
    root = tmp_path / 'repo'
    root.mkdir()
    other_root = tmp_path / 'other'
    other_root.mkdir()
    config = Config(allowed_roots=[root], data_dir=tmp_path / 'state', model_tier='rules')
    registry = ToolRegistry(config)

    def issue(issue_id, target):
        return {
            'id': issue_id, 'title': 'fixture', 'severity': 'high', 'category': 'other',
            'cwe': 'CWE-1', 'confidence': 0.5,
            'locations': [{'path': str(Path(target) / 'vulnerable.py'), 'line': 1,
                           'snippet_hash': 'a' * 64}],
            'evidence': [{'tool': 'patterns', 'raw_ref': 'RAW_SECRET_PAYLOAD',
                          'rule_id': 'lg.fixture'}],
            'explanation': 'SECRET_SOURCE_SNIPPET', 'remediation': '',
            'needs_human_review': False, 'review': 'unreviewed',
        }

    def seed(session, target, ids):
        queued = registry.store.enqueue(session, {'target': str(target)})
        audit_id = queued['audit_id']
        registry.store.update(audit_id, {
            'audit_id': audit_id, 'status': 'completed', 'target': str(target),
            'root': str(target),
            'issues': [issue(issue_id, target) for issue_id in ids], 'warnings': [],
        })
        return audit_id

    try:
        base = seed('owner', root, ['a' * 32])
        current = seed('owner', root, ['a' * 32, 'b' * 32])
        foreign = seed('other', root, ['a' * 32])
        different = seed('owner', other_root, ['a' * 32])

        success = await registry.call('compare_audits', {
            'base_audit_id': base, 'current_audit_id': current}, 'owner')
        assert not success['isError'], success
        data = success['data']
        assert set(data) == {'added', 'removed', 'unchanged'}
        assert [data[group]['count'] for group in ('added', 'removed', 'unchanged')] == [1, 0, 1]
        added = data['added']['issues'][0]
        assert set(added) == {
            'issue_id', 'rule_id', 'scanner', 'path', 'line', 'severity', 'review_status'}
        text = json.dumps(data, ensure_ascii=False)
        for forbidden in ('SECRET_SOURCE_SNIPPET', 'RAW_SECRET_PAYLOAD'):
            assert forbidden not in text

        unauthorized = await registry.call('compare_audits', {
            'base_audit_id': base, 'current_audit_id': current}, 'intruder')
        assert unauthorized['isError']
        assert 'Unknown audit_id for this session' in unauthorized['error']

        different_target = await registry.call('compare_audits', {
            'base_audit_id': base, 'current_audit_id': different}, 'owner')
        assert different_target['isError']
        assert 'different targets' in different_target['error']

        duplicate = await registry.call('compare_audits', {
            'base_audit_id': base, 'current_audit_id': base}, 'owner')
        assert duplicate['isError']
        assert 'must differ' in duplicate['error']
    finally:
        await registry.close()


@pytest.mark.anyio
async def test_real_stdio_compare_audits_call(tmp_path):
    repo = tmp_path / 'repo'
    repo.mkdir()
    source = Path(__file__).resolve().parents[1] / 'fixtures' / 'vulnerable.py'
    (repo / 'vulnerable.py').write_text(source.read_text(encoding='utf-8'), encoding='utf-8')
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({
        'allowed_roots': [str(repo)], 'data_dir': str(tmp_path / 'state'),
        'model_tier': 'rules',
    }), encoding='utf-8')
    params = StdioServerParameters(
        command=sys.executable,
        args=['-m', 'localguard', '--config', str(config), 'mcp'],
        env={'PYTHONPATH': str(Path(__file__).resolve().parents[1])})

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, client_info=Implementation(
                name='LocalGuard compare integration test', version='1.0')) as client:
            await client.initialize()
            listing = await client.list_tools()
            discovered = {tool.name: tool for tool in listing.tools}
            assert set(discovered) == {name for name, tool in TOOLS.items() if tool['exposed']}
            assert discovered['compare_audits'].inputSchema == TOOLS['compare_audits']['inputSchema']
            assert discovered['compare_audits'].outputSchema == TOOLS['compare_audits']['outputSchema']

            async def run_audit():
                queued = await client.call_tool('audit_repository', {
                    'target': str(repo), 'depth': 'quick', 'scanners': ['patterns'],
                    'include_dependencies': False,
                })
                assert not queued.isError
                audit_id = queued.structuredContent['audit_id']
                for _ in range(20):
                    status = await client.call_tool('get_audit_status', {
                        'audit_id': audit_id, 'wait_seconds': 1})
                    assert not status.isError
                    if status.structuredContent['status'] in ('completed', 'failed'):
                        break
                assert status.structuredContent['status'] == 'completed'
                return audit_id

            base = await run_audit()
            current = await run_audit()
            compared = await client.call_tool('compare_audits', {
                'base_audit_id': base, 'current_audit_id': current})
            assert not compared.isError
            assert set(compared.structuredContent) == {'added', 'removed', 'unchanged'}
            for group in ('added', 'removed', 'unchanged'):
                assert set(compared.structuredContent[group]) == {'count', 'issues'}
            duplicate = await client.call_tool('compare_audits', {
                'base_audit_id': base, 'current_audit_id': base})
            assert duplicate.isError
            assert 'must differ' in duplicate.content[0].text
