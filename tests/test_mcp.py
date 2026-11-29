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
