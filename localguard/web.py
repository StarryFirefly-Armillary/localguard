from __future__ import annotations

import base64
from contextlib import asynccontextmanager
import csv
import io
import json
import logging
from pathlib import Path
import re
import secrets
import time
import uuid
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from jsonschema import Draft202012Validator, ValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .audit_compare import compare_audits as compare_audit_results
from .config import Config
from . import diagnostics
from .engine import finding_log_fields
from .model import ModelUnavailable
from .registry import ToolRegistry
from .reporting import export_report
from .schemas import TOOLS


logger = logging.getLogger(__name__)


def review_note_from(data: dict) -> str:
    if 'review_note' not in data:
        return ''
    note = data['review_note']
    if not isinstance(note, str):
        raise ValueError('review_note must be a string')
    if len(note) > REVIEW_NOTE_MAX:
        raise ValueError(f'review_note must be at most {REVIEW_NOTE_MAX} characters')
    return note


def safe_exception_detail(exc: BaseException) -> str:
    """Redact paths, secrets and quoted source-like text before logging."""
    text = str(exc)
    text = re.sub(r'(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+', r'\1[REDACTED]', text)
    text = re.sub(r'(?i)\b(token|secret|password|api[_-]?key)\b\s*[:=]\s*["\']?[^"\'\s,;]+',
                  r'\1=[REDACTED]', text)
    text = re.sub(r'[A-Za-z]:[\\/][^\s"\']+|/(?!\s)[^\s"\']+', '[PATH]', text)
    text = re.sub(r'["\'][^"\']{1,200}["\']', '[REDACTED]', text)
    return text[:300] or type(exc).__name__


CHAT_INPUT = Draft202012Validator({
    'type': 'object', 'additionalProperties': False, 'required': ['message', 'target'],
    'properties': {
        'message': {'type': 'string', 'minLength': 1, 'maxLength': 8000},
        'target': TOOLS['audit_repository']['inputSchema']['properties']['target'],
        'model_tier': TOOLS['audit_repository']['inputSchema']['properties']['model_tier'],
        'history': {'type': 'array', 'maxItems': 12, 'items': {
            'type': 'object', 'additionalProperties': False, 'required': ['role', 'content'],
            'properties': {'role': {'enum': ['user', 'assistant']},
                           'content': {'type': 'string', 'maxLength': 4000}},
        }},
    },
})
HISTORY_BUDGET = 16000
REVIEW_NOTE_MAX = 1000
CSV_FIELDS = ('issue_id', 'rule_id', 'scanner', 'engine', 'path', 'line',
              'severity', 'category', 'cwe', 'review_status', 'triage_verdict', 'review_note',
              'reviewed_at', 'reviewer')
COMPARISON_CSV_FIELDS = ('group', 'issue_id', 'rule_id', 'scanner', 'path', 'line',
                         'severity', 'review_status', 'base_review_status', 'current_review_status')
REVIEW_HISTORY_CSV_FIELDS = ('audit_id', 'time', 'issue_id', 'rule_id', 'scanner',
                             'path', 'line', 'decision', 'reviewer')
CSV_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r', '\n')


def csv_cell(value: object) -> str:
    text = '' if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def comparison_csv_row(group: str, item: dict) -> list:
    return [
        csv_cell(group),
        csv_cell(item.get('issue_id')),
        csv_cell(item.get('rule_id')),
        csv_cell(item.get('scanner')),
        csv_cell(item.get('path')),
        csv_cell(item.get('line')),
        csv_cell(item.get('severity')),
        csv_cell(item.get('review_status')),
        csv_cell(item.get('base_review_status')),
        csv_cell(item.get('current_review_status')),
    ]


def review_history_entry(payload: dict, fallback_time: float) -> dict:
    timestamp = payload.get('time', fallback_time)
    try:
        stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(float(timestamp)))
    except (TypeError, ValueError, OverflowError):
        stamp = ''
    line = payload.get('line')
    return {
        'time': stamp,
        'reviewer': payload.get('reviewer') or None,
        'decision': payload.get('decision') or None,
        'rule_id': payload.get('rule_id') or None,
        'path': payload.get('path') or None,
        'line': line if isinstance(line, int) else None,
    }


def empty_review_counts() -> dict:
    return {'total': 0, 'reviewed': 0, 'unreviewed': 0,
            'confirmed': 0, 'false_positive': 0}


def add_review_counts(counts: dict, issue: dict) -> None:
    counts['total'] += 1
    decision = issue.get('review') or 'unreviewed'
    if decision not in ('confirmed', 'false_positive'):
        decision = 'unreviewed'
    counts[decision] += 1
    counts['reviewed'] = counts['confirmed'] + counts['false_positive']
    counts['unreviewed'] = counts['total'] - counts['reviewed']


def review_summary(result: dict) -> dict:
    overall = empty_review_counts()
    by_rule = {}
    by_scanner = {}
    for issue in result.get('issues', []):
        if not isinstance(issue, dict):
            continue
        add_review_counts(overall, issue)
        identity = finding_log_fields(issue, {})
        rule = identity.get('rule_id') or 'unknown'
        scanner = identity.get('scanner') or 'unknown'
        add_review_counts(by_rule.setdefault(rule, empty_review_counts()), issue)
        add_review_counts(by_scanner.setdefault(scanner, empty_review_counts()), issue)
    return {'overall': overall, 'by_rule': by_rule, 'by_scanner': by_scanner}


def issue_csv_row(issue: dict) -> list:
    identity = finding_log_fields(issue, {})
    triage = issue.get('triage') if isinstance(issue.get('triage'), dict) else {}
    return [
        csv_cell(issue.get('id') or identity['issue_id']),
        csv_cell(issue.get('rule_id') or identity['rule_id'] or 'N/A'),
        csv_cell(issue.get('scanner') or identity['scanner'] or 'N/A'),
        csv_cell(issue.get('engine') or identity['engine'] or 'N/A'),
        csv_cell(identity['path']),
        csv_cell(identity['line']),
        csv_cell(issue.get('severity')),
        csv_cell(issue.get('category')),
        csv_cell(issue.get('cwe')),
        csv_cell(issue.get('review') or 'unreviewed'),
        csv_cell(triage.get('verdict')),
        csv_cell(issue.get('review_note')),
        csv_cell(issue.get('reviewed_at')),
        csv_cell(issue.get('reviewer')),
    ]


def create_app(config: Config | None = None):
    registry = ToolRegistry(config or Config.load())
    sessions = {}
    @asynccontextmanager
    async def lifespan(app):
        registry.engine.start()
        yield
        await registry.close()
    app = FastAPI(title='LocalGuard',docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
    app.state.registry = registry
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=['localhost','127.0.0.1','testserver'])

    @app.middleware('http')
    async def security(request, call_next):
        if request.method=='POST':
            origin = request.headers.get('origin')
            if origin and (urlsplit(origin).hostname not in ('localhost','127.0.0.1','testserver') or urlsplit(origin).netloc!=request.headers.get('host')):
                return JSONResponse({'error':'Cross-origin request rejected'},403)
            sid = request.cookies.get('localguard_session','')
            token = request.headers.get('x-csrf-token','')
            if sid not in sessions or not secrets.compare_digest(token,sessions[sid]):
                return JSONResponse({'error':'Invalid local session or CSRF token; reload the page'},403)
            try:
                size = int(request.headers.get('content-length','0'))
            except ValueError:
                return JSONResponse({'error':'Invalid content length'},400)
            if size>12_000_000:
                return JSONResponse({'error':'Request exceeds the 12MB limit'},413)
            if request.headers.get('content-type','').split(';')[0]!='application/json':
                return JSONResponse({'error':'Use application/json'},415)
            body = bytearray()
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body)>12_000_000:
                    return JSONResponse({'error':'Request exceeds the 12MB limit'},413)
            request._body = bytes(body)
        response = await call_next(request)
        response.headers.update({'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                                 'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store'})
        return response

    def session(request):
        sid = request.cookies.get('localguard_session','')
        if sid not in sessions:
            raise ValueError('Local session expired; reload the page')
        return sid

    @app.exception_handler(ValueError)
    @app.exception_handler(ModelUnavailable)
    async def invalid(request, exc):
        return JSONResponse({'isError':True,'error':str(exc)[:1500],'data':{}},400)

    @app.get('/api/bootstrap')
    async def bootstrap(request: Request):
        sid = request.cookies.get('localguard_session','')
        if sid not in sessions:
            sid = uuid.uuid4().hex
            sessions[sid] = secrets.token_urlsafe(32)
        response = JSONResponse({'session_id':sid,'csrf_token':sessions[sid],
            'config':{'allowed_roots':[str(r) for r in registry.config.allowed_roots],
                      'scanners':['patterns',*sorted(s for s in registry.config.binaries if s!='git')],
                      'scanner_availability':{s:s=='patterns' or s in registry.config.binaries for s in ('patterns','semgrep','gitleaks','gosec','cppcheck','pip-audit','grype')},
                      'model_tier':registry.config.model_tier,'offline':registry.config.offline},'tools':registry.describe()})
        response.set_cookie('localguard_session',sid,httponly=True,samesite='strict')
        return response

    @app.get('/api/diagnostics')
    async def environment_diagnostics(request: Request):
        session(request)
        report = diagnostics.collect(registry.config)
        # Static attributes and os.access() are not proof of real write access.
        # The only trustworthy state comes from the explicit write probe.
        report['write_status'] = 'unknown'
        report['writable_hint'] = diagnostics.writable_error(registry.config.data_dir)
        return report

    @app.post('/api/diagnostics/probe-write')
    async def environment_probe_write(request: Request):
        session(request)
        result = diagnostics.probe_write(registry.config.data_dir)
        result['write_status'] = 'verified_writable' if result.get('ok') else 'verified_unwritable'
        result['hint'] = None if result.get('ok') else diagnostics.writable_error(registry.config.data_dir)
        return result

    @app.post('/api/tools/{name}')
    async def tools(name: str, request: Request):
        arguments = await request.json()
        if not isinstance(arguments,dict):
            raise ValueError('Tool arguments must be an object')
        return await registry.call(name,arguments,session(request),'LocalGuard UI')

    @app.post('/api/review')
    async def review(request: Request):
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError('Request body must be an object')
        note = review_note_from(data)
        meta = registry.store.review(data['audit_id'], session(request), data['issue_id'],
                                     data['decision'], note)
        return {'ok': True, **meta}

    @app.post('/api/audits/{audit_id}/reviews/batch')
    async def batch_review(audit_id: str, request: Request):
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError('Request body must be an object')
        issue_ids = data.get('issue_ids')
        decision = data.get('decision')
        if decision not in ('confirmed', 'false_positive'):
            raise ValueError('decision must be confirmed or false_positive')
        note = review_note_from(data)
        if not isinstance(issue_ids, list) or not issue_ids or len(issue_ids) > 500 \
                or any(not isinstance(item, str) or not item for item in issue_ids):
            raise ValueError('issue_ids must be a non-empty list of at most 500 issue ids')
        sid = session(request)
        result = registry.store.get(audit_id, sid)
        known = {issue.get('id') for issue in result.get('issues', []) if isinstance(issue, dict)}
        seen = set()
        outcomes = []
        for issue_id in issue_ids:
            if issue_id in seen:
                outcome = {'issue_id': issue_id, 'ok': False, 'status': 'duplicate',
                           'error': 'issue_id appears more than once in this request'}
            elif issue_id not in known:
                outcome = {'issue_id': issue_id, 'ok': False, 'status': 'unknown_issue',
                           'error': 'issue_id does not belong to this audit'}
            else:
                try:
                    meta = registry.store.review(audit_id, sid, issue_id, decision, note)
                    outcome = {'issue_id': issue_id, 'ok': True, 'status': 'updated', 'error': None, **meta}
                except Exception as exc:
                    logger.warning('batch_review_failed audit_id=%s issue_id=%s error=%s detail=%s',
                                   audit_id, issue_id, type(exc).__name__, safe_exception_detail(exc))
                    outcome = {'issue_id': issue_id, 'ok': False, 'status': 'failed',
                               'error': 'review_update_failed',
                               'message': '复核状态更新失败，请稍后重试'}
            seen.add(issue_id)
            outcomes.append(outcome)
        succeeded = sum(1 for item in outcomes if item['ok'])
        return {'ok': succeeded == len(outcomes), 'decision': decision,
                'success_count': succeeded, 'failure_count': len(outcomes) - succeeded,
                'results': outcomes}

    @app.get('/api/feedback-stats')
    async def feedback_stats(request: Request):
        # Advisory quality metrics from past human reviews. No findings are
        # suppressed by these numbers; they only inform the user.
        return registry.store.triage_accuracy()

    @app.get('/api/audits/{audit_id}/review-history/export.csv')
    async def export_review_history(audit_id: str, request: Request):
        registry.store.get(audit_id, session(request))
        records = registry.store.review_history(audit_id, limit=None)
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(REVIEW_HISTORY_CSV_FIELDS)
        for record in records:
            entry = review_history_entry(record, record.get('time', 0))
            writer.writerow([
                csv_cell(audit_id),
                csv_cell(entry['time']),
                csv_cell(record.get('issue_id')),
                csv_cell(entry['rule_id']),
                csv_cell(record.get('scanner')),
                csv_cell(entry['path']),
                csv_cell(entry['line']),
                csv_cell(entry['decision']),
                csv_cell(entry['reviewer']),
            ])
        content = ('\ufeff' + buffer.getvalue()).encode('utf-8')
        return Response(content, media_type='text/csv', headers={
            'Content-Disposition': f'attachment; filename="localguard-review-history-{audit_id}.csv"'
        })

    @app.get('/api/audits/{audit_id}/review-summary')
    async def review_summary_endpoint(audit_id: str, request: Request):
        result = registry.store.get(audit_id, session(request))
        return review_summary(result)

    @app.get('/api/audits/{audit_id}/review-history')
    async def review_history(audit_id: str, request: Request, issue_id: str = '',
                             limit: int = 200, latest: bool = False):
        registry.store.get(audit_id, session(request))
        payloads = registry.store.review_history(audit_id, issue_id or None, limit, latest)
        return {'history': [review_history_entry(payload, payload.get('time', 0))
                            for payload in payloads]}

    @app.get('/api/audits/compare/export')
    async def compare_export(request: Request, base: str = '', current: str = ''):
        base = str(base or '').strip()
        current = str(current or '').strip()
        if not base or not current:
            raise ValueError('base and current audit ids are required')
        sid = session(request)
        base_result = registry.store.get(base, sid)
        current_result = registry.store.get(current, sid)
        comparison = compare_audit_results(base_result, current_result)
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(COMPARISON_CSV_FIELDS)
        for group in ('added', 'removed', 'unchanged'):
            for item in comparison[group]['issues']:
                writer.writerow(comparison_csv_row(group, item))
        content = ('\ufeff' + buffer.getvalue()).encode('utf-8')
        return Response(content, media_type='text/csv', headers={
            'Content-Disposition': f'attachment; filename="localguard-compare-{base[:8]}-{current[:8]}.csv"'
        })

    @app.post('/api/audits/compare/export')
    async def compare_export_filtered(request: Request):
        sid = session(request)
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError('Request body must be a JSON object')
        base = str(data.get('base_audit_id') or '').strip()
        current = str(data.get('current_audit_id') or '').strip()
        if not base or not current:
            raise ValueError('base_audit_id and current_audit_id are required')
        issue_ids = data.get('issue_ids')
        if not isinstance(issue_ids, list) or not issue_ids:
            raise ValueError('issue_ids must be a non-empty list')
        if any(not isinstance(issue_id, str) or not issue_id for issue_id in issue_ids):
            raise ValueError('Each issue_id must be a non-empty string')
        base_result = registry.store.get(base, sid)
        current_result = registry.store.get(current, sid)
        comparison = compare_audit_results(base_result, current_result)
        known = {item.get('issue_id')
                 for group in ('added', 'removed', 'unchanged')
                 for item in comparison[group]['issues']}
        unknown = [issue_id for issue_id in issue_ids if issue_id not in known]
        if unknown:
            raise ValueError(f'Unknown issue_id: {unknown[0]}')
        requested = set(issue_ids)
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(COMPARISON_CSV_FIELDS)
        written = 0
        for group in ('added', 'removed', 'unchanged'):
            for item in comparison[group]['issues']:
                if item.get('issue_id') not in requested:
                    continue
                writer.writerow(comparison_csv_row(group, item))
                written += 1
        content = ('\ufeff' + buffer.getvalue()).encode('utf-8')
        return Response(content, media_type='text/csv', headers={
            'Content-Disposition': (f'attachment; filename="localguard-compare-'
                                    f'{base[:8]}-{current[:8]}-filtered.csv"'),
            'X-Filtered-Count': str(written),
        })

    @app.get('/api/audits/compare')
    async def compare_audits(request: Request, base: str = '', current: str = ''):
        base = str(base or '').strip()
        current = str(current or '').strip()
        if not base or not current:
            raise ValueError('base and current audit ids are required')
        sid = session(request)
        base_result = registry.store.get(base, sid)
        current_result = registry.store.get(current, sid)
        result = compare_audit_results(base_result, current_result)
        return {
            'base_audit_id': base,
            'current_audit_id': current,
            'target': str(base_result.get('target') or base_result.get('root') or ''),
            **result,
        }

    @app.get('/api/audits/{audit_id}/logs')
    async def audit_logs(audit_id: str, request: Request, since: int = 0, limit: int = 100):
        # Ownership check: an audit's logs are visible only to its session.
        registry.store.get(audit_id, session(request))
        return {'logs': registry.store.recent_logs(audit_id, since, min(max(limit, 1), 500))}

    @app.get('/api/audits/{audit_id}/export')
    async def export(audit_id: str, request: Request, format: str='json'):
        sid = session(request)
        result = registry.store.get(audit_id,sid)
        all_issues = []
        offset = 0
        while True:
            page = await registry.call('get_audit_status',{'audit_id':audit_id,'offset':offset,'limit':200},sid,'LocalGuard UI export')
            if page['isError']:
                raise ValueError(page['error'])
            all_issues.extend(page['data']['issues'])
            next_offset = page['data'].get('next_offset')
            if next_offset is None:
                break
            if next_offset<=offset:
                raise ValueError('An issue exceeds the response budget; inspect local evidence logs')
            offset = next_offset
        result.update(issues=all_issues,truncated=False)
        content,media,extension = export_report(result,format)
        return Response(content,media_type=media,headers={'Content-Disposition':f'attachment; filename="localguard-{audit_id}.{extension}"'})

    @app.get('/api/audits/{audit_id}/export.csv')
    async def export_csv(audit_id: str, request: Request):
        result = registry.store.get(audit_id, session(request))
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(CSV_FIELDS)
        for issue in result.get('issues', []):
            writer.writerow(issue_csv_row(issue))
        content = ('\ufeff' + buffer.getvalue()).encode('utf-8')
        return Response(content, media_type='text/csv',
                        headers={'Content-Disposition': f'attachment; filename="localguard-{audit_id}.csv"'})

    @app.post('/api/audits/{audit_id}/export.csv')
    async def export_filtered_csv(audit_id: str, request: Request):
        sid = session(request)
        result = registry.store.get(audit_id, sid)
        data = await request.json()
        if not isinstance(data, dict):
            raise ValueError('Request body must be a JSON object')
        issue_ids = data.get('issue_ids')
        if not isinstance(issue_ids, list) or not issue_ids:
            raise ValueError('issue_ids must be a non-empty list')
        if any(not isinstance(issue_id, str) or not issue_id for issue_id in issue_ids):
            raise ValueError('Each issue_id must be a non-empty string')
        issues = [issue for issue in result.get('issues', []) if isinstance(issue, dict)]
        known = {issue.get('id') for issue in issues}
        unknown = [issue_id for issue_id in issue_ids if issue_id not in known]
        if unknown:
            raise ValueError(f'Unknown issue_id: {unknown[0]}')
        requested = set(issue_ids)
        buffer = io.StringIO(newline='')
        writer = csv.writer(buffer, lineterminator='\r\n')
        writer.writerow(CSV_FIELDS)
        for issue in issues:
            if issue.get('id') in requested:
                writer.writerow(issue_csv_row(issue))
        content = ('\ufeff' + buffer.getvalue()).encode('utf-8')
        return Response(content, media_type='text/csv', headers={
            'Content-Disposition': f'attachment; filename="localguard-{audit_id}-filtered.csv"'
        })

    @app.post('/api/chat')
    async def chat(request: Request):
        data = await request.json()
        try:
            CHAT_INPUT.validate(data)
        except ValidationError as exc:
            field = '.'.join(str(part) for part in exc.absolute_path) or 'body'
            raise ValueError(f'Invalid chat request: {field} failed {exc.validator} validation.') from exc
        message = data['message']
        target = data['target']
        registry.validate_target(target)
        tier = data.get('model_tier',registry.config.model_tier)
        history = data.get('history',[])
        try:
            history_bytes = len(json.dumps({'history': history}, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        except UnicodeError as exc:
            raise ValueError('Conversation history must contain valid Unicode text.') from exc
        if history_bytes > HISTORY_BUDGET:
            raise ValueError('Conversation history exceeds the 16000-byte local context budget')
        return await registry.get_model().chat(message,target,tier,registry,session(request),history=history)

    @app.post('/api/image')
    async def image(request: Request):
        sid = session(request)
        data = await request.json()
        suffix = Path(data.get('name','')).suffix.lower()
        if suffix not in ('.png','.jpg','.jpeg','.webp'):
            raise ValueError('Use PNG, JPEG or WebP')
        encoded = data.get('data','').split(',')[-1]
        try:
            content = base64.b64decode(encoded,validate=True)
        except (ValueError,TypeError) as exc:
            raise ValueError('Invalid base64 image') from exc
        if not content or len(content)>8_000_000:
            raise ValueError('Image exceeds the 8MB limit or is empty')
        directory = registry.config.data_dir / 'uploads' / sid
        directory.mkdir(parents=True,exist_ok=True)
        path = directory / (uuid.uuid4().hex+suffix)
        path.write_bytes(content)
        registry.uploads.setdefault(sid, set()).add(path.resolve())
        try:
            result = await registry.call('analyze_image', {
                'image_path': str(path), 'question': data.get('question','Explain this diagram'),
                'model_tier': data.get('model_tier','8gb'),
            }, sid, 'LocalGuard UI')
            if result['isError']:
                raise ValueError(result['error'])
            return result['data']
        finally:
            registry.uploads[sid].discard(path.resolve())
            if not registry.uploads[sid]:
                del registry.uploads[sid]
            path.unlink(missing_ok=True)

    static = Path(__file__).parent / 'static'
    @app.get('/')
    async def index():
        return FileResponse(static/'index.html')
    app.mount('/static',StaticFiles(directory=static),name='static')
    return app
