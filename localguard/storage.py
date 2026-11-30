from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
import hashlib
import json
import math
from pathlib import Path
import os
import sqlite3
import time
import uuid

import psutil

from .schemas import rule_id_from_evidence


def alive(pid, started):
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if isinstance(started, bool) or not isinstance(started, (int, float)):
        return False
    if not math.isfinite(started) or started <= 0 or started > time.time() + 5:
        return False
    try:
        return abs(psutil.Process(pid).create_time() - started) < 1
    except (psutil.Error, OSError, TypeError, ValueError):
        return False


def reviewer_identity(session):
    """Stable, non-reversible label; never persist the raw session token."""
    digest = hashlib.sha256(str(session).encode('utf-8')).hexdigest()
    return 'session-' + digest[:12]


def utc_timestamp():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def is_transient_sqlite_error(exc):
    message = str(exc).lower()
    return 'readonly' in message or 'locked' in message or 'busy' in message


class Store:
    def __init__(self, directory: Path, configuration: str = 'default'):
        self.configuration = configuration
        self.directory = directory
        self.path = directory / 'state.sqlite3'
        with self.connect() as db:
            db.executescript('''
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, session TEXT, created REAL, state TEXT, args TEXT, result TEXT, pid INTEGER, started REAL, configuration TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS reads(session TEXT, path TEXT, hash TEXT, start INTEGER, end INTEGER, PRIMARY KEY(session,path));
                CREATE TABLE IF NOT EXISTS logs(id INTEGER PRIMARY KEY, time REAL, payload TEXT);
                CREATE TABLE IF NOT EXISTS resource(name TEXT PRIMARY KEY, owner TEXT, pid INTEGER, started REAL);
                CREATE TABLE IF NOT EXISTS reviews(audit_id TEXT, issue_id TEXT, decision TEXT, review_note TEXT NOT NULL DEFAULT '', reviewed_at TEXT NOT NULL DEFAULT '', reviewer TEXT NOT NULL DEFAULT '', PRIMARY KEY(audit_id,issue_id));
                CREATE TABLE IF NOT EXISTS scan_cache(key TEXT PRIMARY KEY, created REAL, payload TEXT);
            ''')
            if 'configuration' not in {row['name'] for row in db.execute('PRAGMA table_info(jobs)')}:
                db.execute("ALTER TABLE jobs ADD COLUMN configuration TEXT NOT NULL DEFAULT ''")
                for row in db.execute("SELECT id,result FROM jobs WHERE state='queued'").fetchall():
                    result = json.loads(row['result'])
                    result.update(status='failed', queue_position=0, error='Unbound legacy job; resubmit under the current configuration')
                    db.execute("UPDATE jobs SET state='failed',result=? WHERE id=?", (json.dumps(result), row['id']))
            # Human-review feedback columns (added later; keep old DBs working).
            review_cols = {row['name'] for row in db.execute('PRAGMA table_info(reviews)')}
            if 'rule_id' not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN rule_id TEXT NOT NULL DEFAULT ''")
            if 'model_verdict' not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN model_verdict TEXT NOT NULL DEFAULT ''")
            if 'review_note' not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN review_note TEXT NOT NULL DEFAULT ''")
            if 'reviewed_at' not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN reviewed_at TEXT NOT NULL DEFAULT ''")
            if 'reviewer' not in review_cols:
                db.execute("ALTER TABLE reviews ADD COLUMN reviewer TEXT NOT NULL DEFAULT ''")

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def log(self, **payload):
        # Each log is one independent INSERT, safe to retry. On Windows a WAL
        # write can transiently report SQLITE_READONLY while the file is
        # briefly held by an antivirus/indexer; retry instead of failing the
        # whole audit over a diagnostic record.
        import time as _time
        record = json.dumps(payload, ensure_ascii=False)
        for attempt in range(8):
            try:
                with self.connect() as db:
                    db.execute('INSERT INTO logs(time,payload) VALUES (?,?)', (time.time(), record))
                return
            except sqlite3.OperationalError as exc:
                if attempt < 7 and is_transient_sqlite_error(exc):
                    _time.sleep(min(1.5, 0.1 * (2 ** attempt)))
                    continue
                raise

    def remember(self, session, path, digest, start, end):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO reads VALUES(?,?,?,?,?)', (session,str(path),digest,start,end))

    def latest(self, session, path):
        with self.connect() as db:
            row = db.execute('SELECT * FROM reads WHERE session=? AND path=?', (session,str(path))).fetchone()
            return dict(row) if row else None

    def latest_map(self, session):
        """All view_file read records for a session in one query. Callers that
        stale-check many locations avoid opening a SQLite connection per path."""
        with self.connect() as db:
            return {row['path']: dict(row) for row in
                    db.execute('SELECT * FROM reads WHERE session=?', (session,))}

    def recent_logs(self, audit_id, since_id=0, limit=100):
        """Incremental audit-event log for the UI console.

        Returns entries with id/time/event/message/level, newest-last, so the
        client can pass the last id as `since_id` and append only new rows.
        Tool evidence (raw source snippets) is intentionally excluded — the
        console shows progress/diagnostics, not untrusted source data.
        """
        ERROR_EVENTS = {'audit_failed', 'report_rejected', 'location_rejected',
                        'model_triage_failed', 'warning_explanation_failed',
                        'baseline_failed'}
        SILENT_EVENTS = {'tool_evidence'}
        # UI polling noise: the console should show audit progress, not the
        # client's own status refreshes.
        SILENT_TOOLS = {'get_audit_status', 'list_audits', 'view_file',
                        'list_tree', 'get_ast', 'run_scanner'}
        # Filter UI-noise in SQL, not after LIMIT. Otherwise a page filled by
        # silent rows returns nothing and the client never advances its cursor,
        # so later real events are starved forever.
        silent_placeholders = ','.join('?' for _ in SILENT_TOOLS)
        sql = (
            "SELECT id, time, payload FROM logs WHERE id>? "
            "AND json_extract(payload,'$.audit_id')=? "
            "AND json_extract(payload,'$.event') NOT IN (" + ','.join('?' for _ in SILENT_EVENTS) + ") "
            "AND NOT (json_extract(payload,'$.event')='tool_call' "
            "         AND json_extract(payload,'$.tool_name') IN (" + silent_placeholders + ")) "
            "ORDER BY id ASC LIMIT ?"
        )
        params = (int(since_id), audit_id, *SILENT_EVENTS, *SILENT_TOOLS, int(limit))
        with self.connect() as db:
            rows = db.execute(sql, params).fetchall()
        entries = []
        for row in rows:
            try:
                data = json.loads(row['payload'])
            except (TypeError, ValueError):
                continue
            event = data.get('event', '')
            if event in SILENT_EVENTS:
                continue
            if event == 'tool_call' and data.get('tool_name') in SILENT_TOOLS:
                continue
            message = self._log_message(event, data)
            if not message:
                continue
            level = 'error' if event in ERROR_EVENTS else 'info'
            if event == 'tool_call' and data.get('validation') not in (None, 'passed'):
                level = 'warn'
            if event == 'scanner_completed' and data.get('status') not in (None, 'completed'):
                level = 'warn'
            entries.append({'id': row['id'], 'time': row['time'],
                            'event': event, 'message': message, 'level': level})
        return entries

    @staticmethod
    def _log_message(event, data):
        if event == 'scanner_completed':
            status = data.get('status', '')
            suffix = '' if status == 'completed' else f' · {status}（覆盖不可用，非扫描通过）'
            return f"扫描器 {data.get('scanner', '')} 完成：{data.get('findings', 0)} 条发现 · 进度 {data.get('progress', 0)}%{suffix}"
        if event == 'tool_call':
            name = data.get('tool_name', 'tool')
            validation = data.get('validation', '')
            return f'调用工具 {name}' + (f' · {validation}' if validation else '')
        if event == 'location_validated':
            return '发现位置已通过校验' if data.get('validation') == 'passed' else '发现位置校验未通过'
        if event == 'location_rejected':
            return f'拒绝不可信定位：{str(data.get("reason", ""))[:200]}'
        if event == 'model_explanations':
            return f'AI 解释完成 {data.get("count", 0)} 条（{data.get("tier", "")}）'
        if event == 'model_triage':
            return f'模型分诊已记录 {len(data.get("verdicts", []))} 条判断'
        if event == 'model_triage_failed':
            return f'模型分诊失败，保留确定性发现：{str(data.get("reason", ""))[:160]}'
        if event == 'model_triage_abstained':
            cwe = data.get('cwe') or '未知 CWE'
            reason = '占位条目' if data.get('reason') == 'placeholder' else '无有效 verdict'
            return f'模型未判定需人工复核：{data.get("issue_id", "")}（{cwe}，{reason}）'
        if event == 'warning_explanation_failed':
            return f'覆盖提示翻译失败，保留原文：{str(data.get("reason", ""))[:160]}'
        if event == 'baseline_failed':
            return f'基线对比跳过：{str(data.get("reason", ""))[:160]}'
        if event == 'report_rejected':
            return f'报告校验失败：{str(data.get("error", ""))[:200]}'
        if event == 'audit_failed':
            return f'审查失败：{str(data.get("error", ""))[:200]}'
        if event == 'human_review':
            return f'人工复核：{data.get("decision", "")}'
        return event

    def enqueue(self, session, args):
        audit_id = uuid.uuid4().hex
        result = {'audit_id':audit_id,'status':'queued','queue_position':0,'progress':0,'completed_modules':[],
                  'issues':[],'warnings':[],'truncated':False,'target':args['target'],'model_tier':args.get('model_tier','rules')}
        with self.connect() as db:
            db.execute('INSERT INTO jobs VALUES(?,?,?,?,?,?,NULL,NULL,?)', (audit_id,session,time.time(),'queued',json.dumps(args),json.dumps(result),self.configuration))
            result['queue_position'] = db.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running')").fetchone()[0]
        return result

    def claim(self):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            running = db.execute("SELECT * FROM jobs WHERE state='running'").fetchall()
            for row in running:
                if alive(row['pid'], row['started']):
                    return None
                try:
                    result = json.loads(row['result'])
                except (TypeError, ValueError):
                    result = {}
                if not isinstance(result, dict):
                    result = {}
                result.update(status='failed',error='Audit worker stopped. Submit a new audit.',queue_position=0)
                db.execute('UPDATE jobs SET state=?,result=? WHERE id=?', ('failed',json.dumps(result),row['id']))
            row = db.execute("SELECT * FROM jobs WHERE state='queued' AND configuration=? ORDER BY created LIMIT 1", (self.configuration,)).fetchone()
            if not row:
                return None
            db.execute("UPDATE jobs SET state='running',pid=?,started=? WHERE id=?", (os.getpid(),psutil.Process().create_time(),row['id']))
            return dict(row)

    def update(self, audit_id, result):
        # A report save is the final step of a long audit. Retry a transient
        # WAL/SQLITE_READONLY (antivirus/indexer holding the file on Windows)
        # rather than throwing away the whole result.
        import time as _time
        payload = json.dumps(result, ensure_ascii=False)
        for attempt in range(8):
            try:
                with self.connect() as db:
                    db.execute('UPDATE jobs SET state=?,result=? WHERE id=?',
                               (result['status'], payload, audit_id))
                return
            except sqlite3.OperationalError as exc:
                if attempt < 7 and is_transient_sqlite_error(exc):
                    _time.sleep(min(1.5, 0.1 * (2 ** attempt)))
                    continue
                raise

    def get(self, audit_id, session=None):
        with self.connect() as db:
            row = db.execute('SELECT * FROM jobs WHERE id=?', (audit_id,)).fetchone()
            if not row or (session is not None and row['session'] != session):
                raise ValueError('Unknown audit_id for this session')
            result = json.loads(row['result'])
            result['status'] = row['state']
            result['queue_position'] = db.execute("SELECT count(*) FROM jobs WHERE state IN ('queued','running') AND created<=?",(row['created'],)).fetchone()[0] if row['state']=='queued' else 0
            decisions = {r['issue_id']: {
                'decision': r['decision'], 'note': r['review_note'] or '',
                'reviewed_at': r['reviewed_at'] or '', 'reviewer': r['reviewer'] or '',
            } for r in db.execute('SELECT * FROM reviews WHERE audit_id=?',(audit_id,))}
            # Historical feedback per rule, shown as advisory context only —
            # never used to auto-suppress a finding.
            rule_stats = {}
            for row in db.execute(
                "SELECT rule_id, decision, COUNT(*) n FROM reviews "
                "WHERE rule_id != '' GROUP BY rule_id, decision"):
                entry = rule_stats.setdefault(row['rule_id'], {'confirmed': 0, 'false_positive': 0})
                entry[row['decision']] = row['n']
            for issue in result['issues']:
                decision = decisions.get(issue['id'], {
                    'decision': 'unreviewed', 'note': '', 'reviewed_at': '', 'reviewer': ''})
                issue['review'] = decision['decision']
                issue['review_note'] = decision['note']
                issue['reviewed_at'] = decision['reviewed_at']
                issue['reviewer'] = decision['reviewer']
                ref = ''
                for evidence in issue.get('evidence', []):
                    if isinstance(evidence, dict) and isinstance(evidence.get('raw_ref'), str):
                        ref = evidence['raw_ref']
                        break
                if ref and ref in rule_stats:
                    stats = rule_stats[ref]
                    issue['feedback'] = {
                        'rule_confirmed': stats.get('confirmed', 0),
                        'rule_false_positive': stats.get('false_positive', 0),
                    }
            from .reporting import reorder_by_feedback
            result['issues'] = reorder_by_feedback(result['issues'])
            return result

    def recent(self, session, limit=10):
        """Lightweight audit summaries for one session, newest first.

        Used by the UI to reconnect to in-flight/recent audits after a page
        reload. Deliberately excludes full findings — call get()/get_audit_status
        for the complete, validated report. Completed audits also carry a
        review-progress snapshot limited to issue IDs still present in the
        stored result; running/queued audits intentionally omit it.
        """
        with self.connect() as db:
            rows = db.execute(
                'SELECT id, state, created, result FROM jobs WHERE session=? ORDER BY created DESC LIMIT ?',
                (session, int(limit))).fetchall()
            review_map = {}
            if rows:
                placeholders = ','.join('?' for _ in rows)
                audit_ids = [row['id'] for row in rows]
                for review_row in db.execute(
                        f'SELECT audit_id,issue_id,decision FROM reviews '
                        f'WHERE audit_id IN ({placeholders})', audit_ids):
                    review_map.setdefault(review_row['audit_id'], []).append(review_row)
        audits = []
        for row in rows:
            try:
                result = json.loads(row['result'])
            except (TypeError, ValueError):
                continue
            target = result.get('target', '')
            progress = result.get('progress', 0)
            if not isinstance(progress, int):
                progress = 0
            issues = result.get('issues', [])
            issue_ids = {issue.get('id') for issue in issues
                         if isinstance(issue, dict) and isinstance(issue.get('id'), str)}
            item = {
                'audit_id': row['id'],
                'status': row['state'],
                'target': target if isinstance(target, str) else '',
                'progress': progress,
                'issue_count': len(issues),
                'created': int(row['created']),
            }
            if row['state'] == 'completed':
                counts = {'review_total': len(issue_ids), 'reviewed': 0,
                          'confirmed': 0, 'false_positive': 0}
                seen = set()
                for review_row in review_map.get(row['id'], []):
                    issue_id = review_row['issue_id']
                    decision = review_row['decision']
                    if issue_id not in issue_ids or issue_id in seen:
                        continue
                    if decision not in ('confirmed', 'false_positive'):
                        continue
                    seen.add(issue_id)
                    counts[decision] += 1
                    counts['reviewed'] += 1
                item.update(counts)
            audits.append(item)
        return audits

    def review_history(self, audit_id, issue_id=None, limit=200, latest=False):
        """Structured human-review events for one audit.

        Filtering happens in SQLite (JSON1) so unrelated log rows are never
        returned to the caller. Ordinary calls stay bounded; explicit
        limit=None removes the LIMIT for full-export paths only. `latest=True`
        selects the newest N rows in newest-first order. `time` is filled from
        the log row when an old event lacks it.
        """
        bounded = None
        if limit is not None:
            try:
                bounded = max(1, min(int(limit), 1000))
            except (TypeError, ValueError):
                bounded = 200
        sql = ("SELECT time,payload FROM logs "
               "WHERE json_extract(payload,'$.event')='human_review' "
               "AND json_extract(payload,'$.audit_id')=?")
        params = [audit_id]
        if issue_id:
            sql += " AND json_extract(payload,'$.issue_id')=?"
            params.append(issue_id)
        sql += (" ORDER BY id DESC, time DESC" if latest
                else " ORDER BY id ASC, time ASC")
        if bounded is not None:
            sql += " LIMIT ?"
            params.append(bounded)
        with self.connect() as db:
            rows = db.execute(sql, params).fetchall()
        entries = []
        for row in rows:
            try:
                payload = json.loads(row['payload'])
            except (TypeError, ValueError):
                continue
            if not isinstance(payload, dict):
                continue
            line = payload.get('line')
            entries.append({
                'time': payload.get('time', row['time']),
                'issue_id': payload.get('issue_id'),
                'rule_id': payload.get('rule_id'),
                'scanner': payload.get('scanner'),
                'path': payload.get('path'),
                'line': line if isinstance(line, int) else None,
                'decision': payload.get('decision'),
                'reviewer': payload.get('reviewer'),
            })
        return entries

    def review(self, audit_id, session, issue_id, decision, review_note=''):
        result = self.get(audit_id,session)
        if decision not in ('confirmed','false_positive','unreviewed'):
            raise ValueError('Invalid review decision')
        issue = next((i for i in result['issues'] if i['id'] == issue_id), None)
        if issue is None:
            raise ValueError('Unknown issue_id')
        triage = issue.get('triage')
        # Abstained/uncertain entries have no scored verdict to override.
        overridden = bool(triage and (
            (decision == 'false_positive' and triage.get('verdict') == 'likely_true') or
            (decision == 'confirmed' and triage.get('verdict') == 'likely_false')))
        if triage and overridden:
            triage['overridden'] = True
            issue['triage'] = triage
        # Structured identity comes from the issue's evidence + locations.
        # EVIDENCE.rule_id holds the REAL scanner rule id; raw_ref may be a
        # JSON pointer ('#/results/66') and must never be used as rule_id.
        evidence = next((e for e in issue.get('evidence', []) if isinstance(e, dict)), {})
        evidence_ref = evidence.get('raw_ref') or ''
        # Shared resolver: new issues use evidence.rule_id; legacy issues fall
        # back to raw_ref when it is a real rule id, never a JSON pointer.
        rule_id = rule_id_from_evidence(evidence)
        scanner = evidence.get('tool') or None
        locations = issue.get('locations') or []
        first = locations[0] if locations and isinstance(locations[0], dict) else {}
        verdict = (triage.get('verdict') or '') if triage else ''
        reviewed_at = utc_timestamp()
        reviewer = reviewer_identity(session)
        for attempt in range(8):
            try:
                with self.connect() as db:
                    db.execute('INSERT OR REPLACE INTO reviews(audit_id,issue_id,decision,rule_id,model_verdict,review_note,reviewed_at,reviewer) '
                               'VALUES(?,?,?,?,?,?,?,?)',
                               (audit_id, issue_id, decision, str(rule_id or '')[:200], verdict,
                                review_note or '', reviewed_at, reviewer))
                break
            except sqlite3.OperationalError as exc:
                if attempt < 7 and is_transient_sqlite_error(exc):
                    time.sleep(min(1.5, 0.1 * (2 ** attempt)))
                    continue
                raise
        self.log(event='human_review',audit_id=audit_id,issue_id=issue_id,decision=decision,
                 session=reviewer, reviewer=reviewer, overruled_model=overridden,
                 rule_id=rule_id, model_verdict=verdict or None,
                 scanner=scanner, engine=scanner,
                 path=str(first.get('path') or '')[:1000] or None,
                 line=first.get('line') if isinstance(first.get('line'), int) else None,
                 evidence_ref=evidence_ref or None)
        return {'reviewed_at': reviewed_at, 'reviewer': reviewer}

    def baseline_for(self, target: str, exclude_id: str):
        """Most recent completed audit of the same target, for change review."""
        with self.connect() as db:
            for row in db.execute(
                "SELECT id, args, result FROM jobs WHERE state='completed' AND id!=? ORDER BY created DESC LIMIT 30",
                (exclude_id,)):
                args = json.loads(row['args'])
                if args.get('target') != target:
                    continue
                result = json.loads(row['result'])
                if result.get('issues') is not None:
                    result['audit_id'] = row['id']
                    return result
        return None

    def cache_get(self, key: str, ttl: int = 86400):
        # Enforce TTL on read as well as on put: a stale entry must never be
        # served just because cache_put() has not run again to sweep it.
        with self.connect() as db:
            row = db.execute('SELECT payload, created FROM scan_cache WHERE key=?', (key,)).fetchone()
            if not row or time.time() - row['created'] > ttl:
                return None
            return json.loads(row['payload'])

    def cache_put(self, key: str, payload: dict, ttl: int = 86400) -> None:
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO scan_cache(key,created,payload) VALUES(?,?,?)',
                       (key, time.time(), json.dumps(payload, ensure_ascii=False)))
            db.execute('DELETE FROM scan_cache WHERE created<?', (time.time() - ttl,))

    def triage_accuracy(self) -> dict:
        """How often the model's verdict agreed with a human decision."""
        with self.connect() as db:
            correct = total = 0
            for row in db.execute(
                "SELECT model_verdict, decision, COUNT(*) n FROM reviews "
                "WHERE model_verdict != '' AND decision IN ('confirmed','false_positive') "
                "GROUP BY model_verdict, decision"):
                verdict, decision, n = row['model_verdict'], row['decision'], row['n']
                total += n
                if (verdict == 'likely_true' and decision == 'confirmed') or \
                   (verdict == 'likely_false' and decision == 'false_positive'):
                    correct += n
        return {'agreements': correct, 'decided': total,
                'accuracy': round(correct / total * 100, 1) if total else None}

    @asynccontextmanager
    async def resource(self):
        owner = uuid.uuid4().hex
        while True:
            with self.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                row = db.execute("SELECT * FROM resource WHERE name='host'").fetchone()
                if row and not alive(row['pid'],row['started']):
                    db.execute("DELETE FROM resource WHERE name='host'")
                    row = None
                if not row:
                    db.execute('INSERT INTO resource VALUES(?,?,?,?)',('host',owner,os.getpid(),psutil.Process().create_time()))
                    break
            await asyncio.sleep(0.15)
        try:
            yield
        finally:
            with self.connect() as db:
                db.execute('DELETE FROM resource WHERE owner=?',(owner,))
