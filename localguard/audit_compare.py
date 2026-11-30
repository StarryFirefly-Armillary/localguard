from __future__ import annotations

from .engine import finding_log_fields

REVIEW_STATUSES = ('confirmed', 'false_positive', 'unreviewed')


def normalized_review_status(issue: dict) -> str:
    status = issue.get('review')
    return status if status in REVIEW_STATUSES else 'unreviewed'


def comparison_finding(issue: dict) -> dict:
    """Metadata-only projection of a finding; never includes source or raw payload."""
    identity = finding_log_fields(issue, {})
    return {
        'issue_id': identity.get('issue_id'),
        'rule_id': identity.get('rule_id'),
        'scanner': identity.get('scanner'),
        'path': identity.get('path'),
        'line': identity.get('line'),
        'severity': issue.get('severity'),
        'review_status': normalized_review_status(issue),
    }


def compare_findings(base: dict, current: dict) -> dict:
    base_issues = [issue for issue in base.get('issues', []) if isinstance(issue, dict)]
    current_issues = [issue for issue in current.get('issues', []) if isinstance(issue, dict)]
    base_ids = {issue.get('id') for issue in base_issues}
    current_ids = {issue.get('id') for issue in current_issues}
    added = [comparison_finding(issue) for issue in current_issues if issue.get('id') not in base_ids]
    removed = [comparison_finding(issue) for issue in base_issues if issue.get('id') not in current_ids]
    base_by_id = {issue.get('id'): issue for issue in base_issues}
    unchanged = []
    for issue in current_issues:
        if issue.get('id') not in base_ids:
            continue
        finding = comparison_finding(issue)
        finding['base_review_status'] = normalized_review_status(base_by_id[issue['id']])
        finding['current_review_status'] = finding['review_status']
        unchanged.append(finding)
    return {
        'added': {'count': len(added), 'issues': added},
        'removed': {'count': len(removed), 'issues': removed},
        'unchanged': {'count': len(unchanged), 'issues': unchanged},
    }


def compare_audits(base: dict, current: dict) -> dict:
    """Compare two already ownership-checked audit results.

    Callers are responsible for loading both audits under the same session.
    This helper only enforces identity/target constraints and emits the strict
    metadata-only response shape.
    """
    base_id = str(base.get('audit_id') or '')
    current_id = str(current.get('audit_id') or '')
    if not base_id or not current_id:
        raise ValueError('base and current audit ids are required')
    if base_id == current_id:
        raise ValueError('base and current audit ids must differ')
    base_target = str(base.get('target') or base.get('root') or '')
    current_target = str(current.get('target') or current.get('root') or '')
    if base_target != current_target:
        raise ValueError('Cannot compare audits from different targets')
    return compare_findings(base, current)
