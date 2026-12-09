"""Exact-content, time-bounded human review of known scanner limitations.

This never changes a vendor result or the raw scan decision. A consumer may use
the separate review decision as its merge policy after protecting its review
ledger from unreviewed edits.
"""

from collections import Counter
import datetime as dt
import hashlib
import re

_SHA = re.compile(r"[0-9a-f]{64}\Z")
_PATH = re.compile(r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\Z")
_BLOCKING = {"critical", "high"}
_REVIEWABLE_NVIDIA_REASONS = {"reference_missing", "static_parse_limit"}
_SETTLED = {"completed", "not_applicable", "disabled"}
_BASE_INCOMPLETE = {"ledger_exceptions", "vendor_declared_incomplete"}
# A bounded-parser limit leaves its named static pattern analyzers partial and
# its files partly inspected; nothing else may be incomplete alongside it.
_PARSE_INCOMPLETE = _BASE_INCOMPLETE | {"analyzer_status", "analyzer_work_incomplete",
                                         "limitations", "partial_or_uninspected_files"}


def _sha(value):
    return isinstance(value, str) and bool(_SHA.fullmatch(value))


def _finding_rows(engine):
    """Return an exact multiset of located high/critical findings, or None."""
    findings = [f for f in engine.get("findings", []) if f.get("severity") in _BLOCKING]
    locations = [f for f in engine.get("finding_diagnostics", {}).get("locations", [])
                 if f.get("severity") in _BLOCKING]
    if (engine.get("finding_diagnostics", {}).get("unavailable")
            or engine.get("finding_diagnostics", {}).get("truncated")):
        return None
    normalized = Counter((f.get("rule_id"), f.get("severity")) for f in findings)
    located = Counter((f.get("rule_id"), f.get("severity")) for f in locations)
    if engine["engine"] == "nvidia":
        matches = set(normalized) == set(located)
    else:
        matches = normalized == located
    if not matches:
        return None
    rows = []
    for row in locations:
        if not isinstance(row.get("rule_id"), str) or not _PATH.fullmatch(str(row.get("file", ""))):
            return None
        if not isinstance(row.get("line"), int) or row["line"] < 1:
            return None
        rows.append((engine["engine"], row["rule_id"], row["severity"], row["file"], row["line"]))
    return Counter(rows)


def _coverage_rows(engine):
    """Admit only NVIDIA reference-resolution and located parse-limit exceptions.

    Without a parse limit every file must be fully inspected. With one, the
    partial analyzer work must equal, analyzer by analyzer, what the located
    parse limits name, and no other analyzer, file or input may be incomplete.
    """
    if engine["status"] != "incomplete":
        return Counter()
    if engine["engine"] != "nvidia" or engine.get("errors") != ["analysis_incomplete"]:
        return None
    coverage = engine.get("coverage", {})
    details = coverage.get("analyzer_details")
    reasons = coverage.get("ledger_reason_counts", {})
    if not isinstance(reasons, dict) or not reasons or set(reasons) - _REVIEWABLE_NVIDIA_REASONS:
        return None
    total = coverage.get("total_components")
    if (coverage.get("complete") is not False or coverage.get("execution_successful") is not True
            or not isinstance(total, int) or total < 1
            or coverage.get("scanned_components") != coverage.get("fully_inspected_files")
            or coverage.get("entirely_uninspected_files") != 0
            or coverage.get("ledger_fatal_count") != 0
            or coverage.get("exclusion_count") != 0
            or coverage.get("analyzer_details_truncated") is not False
            or not isinstance(details, list) or not details
            or any(not isinstance(a, dict) for a in details)
            or any(a.get(k) != 0 for a in details for k in ("skipped", "failed", "unaccounted"))):
        return None
    parse_limits = reasons.get("static_parse_limit", 0)
    if not parse_limits:
        if (coverage.get("coverage_percent") != 100.0
                or coverage.get("fully_inspected_files") != total
                or coverage.get("partially_inspected_files") != 0
                or coverage.get("limitation_count") != 0
                or set(coverage.get("incomplete_reasons", [])) != _BASE_INCOMPLETE
                or any(a.get("status") not in _SETTLED or a.get("partial") != 0 for a in details)):
            return None
    else:
        partial_files = coverage.get("partially_inspected_files")
        degraded = [a for a in details if a.get("status") not in _SETTLED]
        if (type(partial_files) is not int or not 1 <= partial_files <= parse_limits
                or coverage.get("fully_inspected_files") != total - partial_files
                or coverage.get("limitation_count") != len(degraded)
                or not set(coverage.get("incomplete_reasons", [])) <= _PARSE_INCOMPLETE
                or any(type(a.get("partial")) is not int or a["partial"] < 0 for a in details)
                or any(a["partial"] == 0 for a in degraded)
                or any(a["partial"] and a.get("status") in _SETTLED for a in details)):
            return None
    diagnostics = engine.get("coverage_diagnostics", {})
    locations = diagnostics.get("locations", [])
    if (diagnostics.get("unavailable") or diagnostics.get("truncated")
            or not isinstance(locations, list)):
        return None
    rows = Counter()
    named = Counter()
    for row in locations:
        if not isinstance(row, dict):
            return None
        reason = row.get("reason_code")
        occurrences = row.get("occurrences")
        if (reason not in _REVIEWABLE_NVIDIA_REASONS
                or not _PATH.fullmatch(str(row.get("file", "")))
                or type(row.get("line")) is not int or row["line"] < 1
                or type(occurrences) is not int or occurrences < 1):
            return None
        if reason == "static_parse_limit":
            analyzers = row.get("analyzers")
            if (not isinstance(analyzers, dict) or not analyzers
                    or any(type(n) is not int or n < 1 for n in analyzers.values())):
                return None
            named.update(analyzers)
        elif "analyzers" in row:
            return None
        rows[(engine["engine"], reason, row["file"], row["line"])] += occurrences
    if sum(rows.values()) != coverage.get("ledger_exception_count") or sum(rows.values()) != sum(reasons.values()):
        return None
    if Counter({reason: sum(count for row, count in rows.items() if row[1] == reason)
                for reason in reasons}) != Counter(reasons):
        return None
    partial = Counter({a.get("analyzer"): a["partial"] for a in details if a.get("partial")})
    if partial != named:
        return None
    return rows


def _ledger_rows(rows, fields, counted=False):
    if not isinstance(rows, list):
        return None
    try:
        values = [tuple(row[field] for field in fields) for row in rows]
    except (KeyError, TypeError):
        return None
    if any(type(value[-1]) is not int or value[-1] < 1 for value in values):
        return None
    if not counted:
        return Counter(values)
    result = Counter()
    for row, value in zip(rows, values):
        if not isinstance(row, dict):
            return None
        count = row.get("occurrences")
        if type(count) is not int or count < 1:
            return None
        result[value] += count
    return result


def _valid_common(record, today):
    try:
        expiry = dt.date.fromisoformat(record["expires"])
    except (KeyError, TypeError, ValueError):
        return False
    return (today <= expiry <= today + dt.timedelta(days=90)
            and isinstance(record.get("reviewer"), str) and bool(record["reviewer"].strip())
            and isinstance(record.get("rationale"), str) and len(record["rationale"].strip()) >= 20)


def _occurrence_index(occurrences, today):
    """Map (package, engine, rule-or-reason, severity, file, line) to a line digest.

    An occurrence review covers one located blocker on one exact line of text,
    whatever else in the package changes. Any malformed record denies all.
    """
    index = {}
    for record in occurrences:
        if not isinstance(record, dict) or not _valid_common(record, today):
            return None
        kind = record.get("kind")
        engine = record.get("engine")
        package, file, line, digest = (record.get(k) for k in ("package", "file", "line", "line_sha256"))
        if (engine not in {"cisco", "nvidia"} or not isinstance(package, str) or not _PATH.fullmatch(package)
                or not _PATH.fullmatch(str(file or "")) or type(line) is not int or line < 1 or not _sha(digest)
                or any(part in {".", ".."} for part in f"{package}/{file}".split("/"))):
            return None
        if kind == "finding":
            rule, severity = record.get("rule_id"), record.get("severity")
            if not isinstance(rule, str) or not rule or severity not in _BLOCKING:
                return None
            key = (package, engine, rule, severity, file, line)
        elif kind == "coverage_gap":
            reason = record.get("reason_code")
            if engine != "nvidia" or reason not in _REVIEWABLE_NVIDIA_REASONS:
                return None
            key = (package, engine, reason, None, file, line)
        else:
            return None
        if key in index:
            return None
        index[key] = digest
    return index


def _occurrences_cover(package, findings, coverage, index, read_line):
    """True when every located blocker has a matching review of its current line."""
    if read_line is None or not (findings or coverage):
        return False
    keys = [(package, e, rule, sev, file, line) for (e, rule, sev, file, line) in findings]
    keys += [(package, e, reason, None, file, line) for (e, reason, file, line) in coverage]
    for key in keys:
        digest = index.get(key)
        if digest is None:
            return False
        text = read_line(package, key[4], key[5])
        if not isinstance(text, bytes) or hashlib.sha256(text).hexdigest() != digest:
            return False
    return True


def evaluate(report, ledger, today=None, read_line=None):
    """Return separate policy evidence; never mutate the raw report.

    A blocked package passes review when either one package record matches its
    exact content and every blocker, or every located blocker has an occurrence
    record whose line digest matches the scanned line. ``read_line(package,
    file, line)`` returns that line's bytes without its line ending, or None.
    """
    today = today or dt.datetime.now(dt.timezone.utc).date()
    denied = {"decision": "review-required", "reason": "unmatched-or-unreviewable-evidence", "reviewed_packages": 0}
    if report.get("decision") == "pass" and report.get("complete") is True:
        return {"decision": "raw-pass", "reason": "vendor-analysis-passed", "reviewed_packages": 0}
    occurrences = ledger.get("occurrences", []) if isinstance(ledger, dict) else None
    if (report.get("decision") not in {"incomplete", "review-required"}
            or not isinstance(ledger, dict) or ledger.get("schema") != 1
            or not isinstance(ledger.get("reviews"), list)
            or not isinstance(occurrences, list) or len(occurrences) > 4096
            or not _sha(report.get("toolchain", {}).get("fingerprint"))):
        return denied
    reviews = ledger["reviews"]
    if len(reviews) > 512 or any(not isinstance(r, dict) for r in reviews):
        return denied
    by_package = {r.get("package"): r for r in reviews}
    if len(by_package) != len(reviews):
        return denied
    index = _occurrence_index(occurrences, today)
    if index is None:
        return denied
    reviewed = 0
    found_critical = 0
    found_incomplete = False
    for package in report.get("packages", []):
        engines = package.get("engines", [])
        if len(engines) != 2 or {e.get("engine") for e in engines} != {"cisco", "nvidia"}:
            return denied
        found_critical += sum(f.get("severity") in _BLOCKING for e in engines for f in e.get("findings", []))
        found_incomplete |= any(e.get("status") == "incomplete" for e in engines)
        blocking = any(e.get("status") == "incomplete" or any(
            f.get("severity") in _BLOCKING for f in e.get("findings", [])) for e in engines)
        if not blocking:
            continue
        if package.get("content", {}).get("metadata_generated") is not False:
            return denied
        findings = Counter()
        coverage = Counter()
        for engine in engines:
            one_findings = _finding_rows(engine)
            one_coverage = _coverage_rows(engine)
            if one_findings is None or one_coverage is None:
                return denied
            findings += one_findings
            coverage += one_coverage
        record = by_package.get(package.get("package"))
        package_match = record is not None and (
            _sha(record.get("content_sha256")) and _valid_common(record, today)
            and record["content_sha256"] == package.get("content", {}).get("sha256")
            and record.get("toolchain_fingerprint") == report["toolchain"]["fingerprint"]
            and findings == _ledger_rows(record.get("findings"), ("engine", "rule_id", "severity", "file", "line"))
            and coverage == _ledger_rows(record.get("coverage_gaps"), ("engine", "reason_code", "file", "line"), counted=True))
        # A stale package record does not block line-level reviews that cover every blocker.
        if not package_match and not _occurrences_cover(package.get("package"), findings, coverage, index, read_line):
            return denied
        reviewed += 1
    if (not reviewed or report.get("expected_packages") != len(report.get("packages", []))
            or report.get("high_or_critical_findings") != found_critical
            or report.get("decision") != ("incomplete" if found_incomplete else "review-required")):
        return denied
    return {"decision": "reviewed-limitation", "reason": "exact-evidence-reviewed", "reviewed_packages": reviewed}
