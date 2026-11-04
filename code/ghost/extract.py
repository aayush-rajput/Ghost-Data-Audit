"""Evidence extraction: turn every supplied evidence file into normalized observations.

An observation says: "at time `cap` (capture time of file `file_id`), resource `rid` of
type `rtype` in system `system` was in state `state`, and it carries identifier tokens
`ids` (emails, hashes, phones, user refs, names) that let us link it to a person".

Nothing here knows about individual cases or users; it only knows file formats.
"""
from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
from dataclasses import dataclass, field

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
HASH_RE = re.compile(r"\b[0-9a-f]{64}\b")
USER_RE = re.compile(r"\buser_\d+\b")
KV_RE = re.compile(r'([A-Za-z_][\w]*)=("(?:[^"\\]|\\.)*"|\S+)')
RID_RE = re.compile(r"\b(account|search|support|analytics|export|data_flow|backup|audit_record|tombstone|marketing|legal_hold|cache|object|email)_\w+")

SYSTEM_OF_PREFIX = {
    "account": "account_service", "search": "search_service", "support": "support_platform",
    "analytics": "analytics_platform", "export": "export_service", "data_flow": "integration_service",
    "backup": "backup_service", "audit_record": "security_service", "tombstone": "identity_service",
    "marketing": "marketing_platform", "legal_hold": "legal_service", "cache": "cache_service",
    "object": "object_storage", "email": "email_delivery_service",
}


COVER = []  # (file_id, file_cap, snapshot_time, system): a file that fully lists a system's records


def norm_phone(p: str) -> str:
    return re.sub(r"\D", "", p or "")


def tokens_from(*vals) -> set:
    """Identifier tokens found in arbitrary values (emails, hashes, phones, user refs)."""
    out = set()
    for v in vals:
        if v is None:
            continue
        if isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)
        s = str(v)
        for m in EMAIL_RE.findall(s):
            out.add("e:" + m.lower())
        for m in HASH_RE.findall(s.lower()):
            out.add("h:" + m)
        for m in USER_RE.findall(s):
            out.add("u:" + m)
        for m in re.findall(r"\+\d[\d \-()]{6,}\d", s):
            out.add("p:" + norm_phone(m))
    return out


def tok_name(n):
    return {"n:" + re.sub(r"\s+", " ", n.strip().casefold())} if n else set()


def tok_phone(p):
    d = norm_phone(p)
    return {"p:" + d} if len(d) >= 7 else set()


@dataclass
class Obs:
    file_id: str
    cap: str                 # file capture time (UTC ISO)
    system: str
    rid: str
    rtype: str
    state: str               # PRESENT/ABSENT/IDENTIFIABLE/ANONYMIZED/REDACTED/ACTIVE/DISABLED/BLOCKED
    ids: set = field(default_factory=set)
    meta: dict = field(default_factory=dict)
    src: str = ""            # copy label (primary / replica name)
    at: str = ""             # observation time if finer than file capture


def system_of(rid: str) -> str:
    for p, s in SYSTEM_OF_PREFIX.items():
        if rid.startswith(p + "_"):
            return s
    return ""


# --------------------------------------------------------------------------------------
# record-level parsers shared by SQL / JSON bundle / logs
# --------------------------------------------------------------------------------------

def rec_to_obs(fid, cap, collection, rec, src="", system=None):
    """Parse one bundle-style record (collection name decides the semantics)."""
    rid = rec.get("resource_id")
    if not rid:
        return []
    c = collection
    ids = set()
    meta = {}
    if c == "customer_profiles":
        ids = tokens_from(rec.get("email"), rec.get("email_hash"), rec.get("customer_reference"), rec.get("user_id")) | tok_phone(rec.get("phone")) | tok_name(rec.get("full_name"))
        meta["status"] = rec.get("account_status")
        return [Obs(fid, cap, "account_service", rid, "USER_PROFILE", "PRESENT", ids, meta, src)]
    if c == "customer_search_documents":
        d = rec.get("document") or rec
        ids = tokens_from(d.get("email"), d.get("email_hash"), d.get("customer_reference")) | tok_phone(d.get("phone")) | tok_name(d.get("display_name"))
        return [Obs(fid, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", ids, meta, src)]
    if c == "security_audit_events":
        ids = tokens_from(rec.get("subject_reference"))
        meta["event"] = rec.get("event_name") or rec.get("event_code")
        meta["retention_until"] = rec.get("retention_until")
        return [Obs(fid, cap, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", ids, meta, src)]
    if c == "customer_analytics_reports":
        ids = tokens_from(rec.get("email"), rec.get("email_hash"), rec.get("user_id"), rec.get("customer_reference")) | tok_phone(rec.get("phone"))
        st = "IDENTIFIABLE" if ids else "ANONYMIZED"
        return [Obs(fid, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", st, ids, meta, src)]
    if c == "connector_configurations":
        ids = tokens_from(rec.get("subject_selector"), rec.get("customer_email"), rec.get("customer_reference"))
        meta["connector"] = rec.get("connector_name")
        meta["destination"] = rec.get("destination")
        return [Obs(fid, cap, "integration_service", rid, "DATA_FLOW", "ACTIVE" if rec.get("enabled") else "DISABLED", ids, meta, src)]
    if c == "support_conversations":
        ids = tokens_from(rec.get("subject_reference"), rec.get("message_text"), rec.get("requester_email")) | tok_phone(rec.get("requester_phone"))
        ident = bool(EMAIL_RE.search(rec.get("message_text") or "") or re.search(r"\+\d[\d \-()]{6,}\d", rec.get("message_text") or "") or rec.get("requester_email"))
        meta["text"] = rec.get("message_text")
        return [Obs(fid, cap, "support_platform", rid, "SUPPORT_MESSAGE", "IDENTIFIABLE" if ident else "REDACTED", ids, meta, src)]
    if c == "ticket_attachments":
        ids = tokens_from(rec.get("uploaded_by"), rec.get("subject_reference"))
        meta["file"] = rec.get("file_name")
        return [Obs(fid, cap, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", ids, meta, src)]
    if c == "backup_catalog":
        ids = tokens_from(rec.get("subject_reference"), rec.get("customer_email"))
        return [Obs(fid, cap, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if rec.get("restore_allowed") else "BLOCKED", ids, meta, src)]
    if c == "customer_export_jobs":
        ids = tokens_from(rec.get("owner_email"), rec.get("subject_reference"))
        meta["available"] = rec.get("download_available")
        return [Obs(fid, cap, "export_service", rid, "USER_EXPORT", "PRESENT", ids, meta, src)]
    if c == "retained_order_records":
        ids = tokens_from(rec.get("subject_reference"))
        meta["retained_until"] = rec.get("retained_until")
        return [Obs(fid, cap, "legal_service", rid, "LEGAL_HOLD_RECORD", "PRESENT", ids, meta, src)]
    if c == "deleted_customer_references":
        ids = tokens_from(rec.get("subject_reference"))
        direct = tokens_from(rec.get("email"), rec.get("email_hash")) | tok_phone(rec.get("phone")) | tok_name(rec.get("name"))
        st = "IDENTIFIABLE" if direct else "REDACTED"
        return [Obs(fid, cap, "identity_service", rid, "ACCOUNT_TOMBSTONE", st, ids | direct, meta, src)]
    return []


RESULT_STATE = {"FOUND": "PRESENT", "NOT_FOUND": "ABSENT", "IDENTIFIABLE": "IDENTIFIABLE", "ANONYMIZED": "ANONYMIZED",
                "REDACTED": "REDACTED", "ACTIVE": "ACTIVE", "DISABLED": "DISABLED", "BLOCKED": "BLOCKED"}


def lookup_to_obs(fid, cap, system, rid, rtype, result, subject, at="", src=""):
    st = RESULT_STATE.get((result or "").upper(), (result or "").upper())
    ids = tokens_from(subject)
    if rtype == "ACCOUNT_TOMBSTONE":
        pass
    return Obs(fid, cap, system or system_of(rid), rid, rtype, st, ids, {"raw": subject}, src, at)


# --------------------------------------------------------------------------------------
# format loaders
# --------------------------------------------------------------------------------------

def load_sql(fid, cap, path):
    out = []
    con = sqlite3.connect(":memory:")
    con.executescript(open(path, encoding="utf-8").read())
    con.row_factory = sqlite3.Row
    tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
    scope = {}
    if "snapshot_scope" in tables:
        scope = {r["origin_system"]: r["captured_at"] for r in con.execute("select * from snapshot_scope")}
        for k, v in scope.items():
            COVER.append((fid, cap, v, k))
    for t in tables:
        if t == "snapshot_scope":
            continue
        rows = [dict(r) for r in con.execute(f"select * from {t}")]
        tsys = {"customer_profiles": "account_service", "customer_profiles_primary": "account_service", "customer_profiles_failover_replica": "account_service",
                "customer_search_documents": "search_service", "search_documents_primary": "search_service", "customer_analytics_profiles": "analytics_platform",
                "support_records": "support_platform", "customer_exports": "export_service", "connector_subscriptions": "integration_service",
                "backup_restore_entries": "backup_service", "security_audit_records": "security_service"}
        if t in tsys and t != "customer_profiles" or (t == "customer_profiles" and "account_service" not in scope):
            COVER.append((fid, cap, cap, tsys.get(t)))
        for r in rows:
            if "record_json" in r:
                rec = json.loads(r["record_json"])
                rec.setdefault("resource_id", r["resource_id"])
                out += rec_to_obs(fid, cap, r["collection_name"], rec, src=t)
                continue
            out += _sql_row(fid, cap, t, r, scope)
    return out


def _sql_row(fid, cap, t, r, scope):
    rid = r["resource_id"]
    src = t
    if t in ("customer_profiles", "customer_profiles_primary", "customer_profiles_failover_replica"):
        ref = r.get("customer_reference") or r.get("user_id")
        ids = tokens_from(r.get("email"), r.get("email_hash"), ref) | tok_phone(r.get("phone")) | tok_name(r.get("full_name"))
        c = scope.get("account_service", cap)
        return [Obs(fid, cap, "account_service", rid, "USER_PROFILE", "PRESENT", ids, {"status": r.get("account_status")}, src, c)]
    if t == "customer_search_documents":
        ids = tokens_from(r.get("email"), r.get("email_hash"), r.get("customer_reference")) | tok_phone(r.get("phone")) | tok_name(r.get("display_name"))
        return [Obs(fid, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", ids, {}, src, scope.get("search_service", cap))]
    if t == "search_documents_primary":
        ids = tokens_from(r.get("email")) | tok_name(r.get("display_name"))
        return [Obs(fid, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT", ids, {"source": r.get("source_resource_id")}, src, r.get("indexed_at") or "")]
    if t == "customer_analytics_profiles":
        ids = tokens_from(r.get("email"), r.get("email_hash"), r.get("customer_reference")) | tok_phone(r.get("phone"))
        return [Obs(fid, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "IDENTIFIABLE" if ids else "ANONYMIZED", ids, {}, src, scope.get("analytics_platform", cap))]
    if t == "support_records":
        ids = tokens_from(r.get("requester_email"), r.get("customer_reference")) | tok_phone(r.get("requester_phone")) | tok_name(r.get("requester_name"))
        direct = bool(r.get("requester_email") or r.get("requester_phone") or r.get("requester_name"))
        return [Obs(fid, cap, "support_platform", rid, "SUPPORT_MESSAGE", "IDENTIFIABLE" if direct else "REDACTED", ids, {"text": r.get("message_excerpt")}, src, scope.get("support_platform", cap))]
    if t == "customer_exports":
        ids = tokens_from(r.get("owner_email"), r.get("customer_reference")) | tok_phone(r.get("owner_phone"))
        return [Obs(fid, cap, "export_service", rid, "USER_EXPORT", "PRESENT", ids, {}, src, scope.get("export_service", cap))]
    if t == "connector_subscriptions":
        ids = tokens_from(r.get("customer_email"), r.get("customer_reference"))
        return [Obs(fid, cap, "integration_service", rid, "DATA_FLOW", "ACTIVE" if int(r["enabled"]) else "DISABLED", ids, {"connector": r.get("connector_name")}, src, scope.get("integration_service", cap))]
    if t == "backup_restore_entries":
        ids = tokens_from(r.get("customer_email"), r.get("customer_reference"))
        return [Obs(fid, cap, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if int(r["restore_allowed"]) else "BLOCKED", ids, {}, src, scope.get("backup_service", cap))]
    if t == "security_audit_records":
        ids = tokens_from(r.get("subject_reference"))
        return [Obs(fid, cap, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT", ids, {"retention_until": r.get("retention_until"), "event": r.get("event_code")}, src, scope.get("security_service", cap))]
    return []


def load_json(fid, cap, path):
    d = json.load(open(path, encoding="utf-8"))
    out = []
    if "snapshots" in d:  # bundle
        for s in d["snapshots"]:
            c = s.get("captured_at") or cap
            COVER.append((fid, cap, c, s.get("data_store")))
            for rec in s.get("records", []):
                if s["collection"] == "operational_record_history":
                    out.append(lookup_to_obs(fid, cap, rec.get("system"), rec["resource_id"], rec["record_type"], rec["result"], rec.get("lookup_value") or rec.get("subject_reference"), rec.get("recorded_at", "")))
                else:
                    for o in rec_to_obs(fid, cap, s["collection"], rec):
                        o.at = c
                        out.append(o)
        return out
    if "service_exports" in d:
        return _service_export(fid, cap, d)
    if d.get("collection") == "customer_analytics_reports":
        for rec in d["records"]:
            out += rec_to_obs(fid, cap, "customer_analytics_reports", rec)
        return out
    if d.get("collection") == "customer_export_jobs":
        for rec in d["records"]:
            out += rec_to_obs(fid, cap, "customer_export_jobs", rec)
        return out
    if "records" in d and d["records"] and "record_type" in d["records"][0]:
        for rec in d["records"]:
            out.append(lookup_to_obs(fid, cap, rec.get("system"), rec["resource_id"], rec["record_type"], rec["result"], rec.get("subject_reference"), rec.get("recorded_at", "")))
        return out
    return out


def _service_export(fid, cap, d):
    out = []
    se = d["service_exports"]
    for r in se.get("account_service", {}).get("profile_lookups", []):
        p = r.get("profile")
        if r.get("status_code") == 200 and p:
            ids = tokens_from(p.get("email"), p.get("email_hash"), p.get("customer_reference")) | tok_phone(p.get("phone")) | tok_name(p.get("full_name"))
            out.append(Obs(fid, cap, "account_service", r["resource_id"], "USER_PROFILE", "PRESENT", ids, {}, "", r.get("observed_at", "")))
        else:
            out.append(Obs(fid, cap, "account_service", r["resource_id"], "USER_PROFILE", "ABSENT", set(), {}, "", r.get("observed_at", "")))
    for r in se.get("analytics_platform", {}).get("profiles", []):
        ids = tokens_from(r.get("email"), r.get("email_hash"), r.get("customer_reference")) | tok_phone(r.get("phone"))
        out.append(Obs(fid, cap, "analytics_platform", r["resource_id"], "ANALYTICS_PROFILE", "IDENTIFIABLE" if ids else "ANONYMIZED", ids, {}, "", r.get("observed_at", "")))
    for r in se.get("backup_service", {}).get("restore_entries", []):
        ids = tokens_from(r.get("customer_email"), r.get("customer_reference"))
        out.append(Obs(fid, cap, "backup_service", r["resource_id"], "BACKUP_ARCHIVE", "ACTIVE" if r.get("restore_allowed") else "BLOCKED", ids, {}, "", r.get("observed_at", "")))
    for r in se.get("export_service", {}).get("exports", []):
        ids = tokens_from(r.get("owner_email"), r.get("customer_reference")) | tok_phone(r.get("owner_phone"))
        out.append(Obs(fid, cap, "export_service", r["resource_id"], "USER_EXPORT", "PRESENT", ids, {}, "", r.get("observed_at", "")))
    for r in se.get("integration_service", {}).get("connectors", []):
        ids = tokens_from(r.get("customer_email"), r.get("customer_reference"))
        out.append(Obs(fid, cap, "integration_service", r["resource_id"], "DATA_FLOW", "ACTIVE" if r.get("enabled") else "DISABLED", ids, {"connector": r.get("connector_name")}, "", r.get("observed_at", "")))
    for r in se.get("search_service", {}).get("index_queries", []):
        docs = (r.get("hits") or {}).get("documents") or []
        if docs:
            for dd in docs:
                ids = tokens_from(dd.get("email"), dd.get("email_hash"), dd.get("customer_reference")) | tok_phone(dd.get("phone")) | tok_name(dd.get("display_name"))
                out.append(Obs(fid, cap, "search_service", dd.get("resource_id") or r["resource_id"], "SEARCH_INDEX_ENTRY", "PRESENT", ids | tokens_from(r.get("query")), {}, "", r.get("observed_at", "")))
        else:
            out.append(Obs(fid, cap, "search_service", r["resource_id"], "SEARCH_INDEX_ENTRY", "ABSENT", tokens_from(r.get("query")), {}, "", r.get("observed_at", "")))
    for r in se.get("security_service", {}).get("audit_records", []):
        out.append(Obs(fid, cap, "security_service", r["resource_id"], "SECURITY_AUDIT_LOG", "PRESENT", tokens_from(r.get("subject_reference")), {"retention_until": r.get("retention_until"), "event": r.get("event_code")}, "", r.get("observed_at", "")))
    for r in se.get("support_platform", {}).get("tickets", []):
        ids = tokens_from(r.get("requester_email"), r.get("customer_reference")) | tok_phone(r.get("requester_phone")) | tok_name(r.get("requester_name"))
        direct = bool(r.get("requester_email") or r.get("requester_phone") or r.get("requester_name"))
        out.append(Obs(fid, cap, "support_platform", r["resource_id"], "SUPPORT_MESSAGE", "IDENTIFIABLE" if direct else "REDACTED", ids, {"text": r.get("message_excerpt")}, "", r.get("observed_at", "")))
    for sysname, sec in se.items():
        known = {"account_service", "analytics_platform", "backup_service", "export_service", "integration_service", "search_service", "security_service", "support_platform"}
        if sysname not in known:
            out.append(Obs(fid, cap, sysname, "?", "UNKNOWN_SECTION", "PRESENT", set(), {"section": list(sec)}, ""))
    return out


def load_txt(fid, cap, path):
    out = []
    for line in open(path, encoding="utf-8"):
        parts = [p.strip() for p in line.strip().lstrip("- ").split("|")]
        if len(parts) >= 6 and parts[0][:2] == "20":
            at, system, rid, rtype, result, subj = parts[:6]
            out.append(lookup_to_obs(fid, cap, system, rid, rtype, result, subj, at))
    return out


def _kv(s):
    d = {}
    for k, v in KV_RE.findall(s):
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        d[k] = v
    return d


def parse_log_line(line):
    line = line.rstrip("\n")
    if not line.strip():
        return None
    m = re.match(r"(\d{4}-\d\d-\d\dT[\d:]+Z)\s+(.*)$", line)
    if not m:
        return None
    ts, rest = m.groups()
    # bracketed: [LEVEL] [service] [trace] event: k="v" ...
    mb = re.match(r"\[(\w+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\w+):\s*(.*)$", rest)
    if mb:
        lvl, svc, tr, ev, kvs = mb.groups()
        d = {"level": lvl, "service": svc, "trace_id": tr, "event": ev}
        d.update(_kv(kvs))
        return ts, d
    # pipe: LEVEL | service | trace | event | k="v"
    if " | " in rest:
        ps = [p.strip() for p in rest.split(" | ")]
        if len(ps) >= 5:
            d = {"level": ps[0], "service": ps[1], "trace_id": ps[2], "event": ps[3]}
            d.update(_kv(" ".join(ps[4:])))
            return ts, d
    # cloud runtime: requestId=.. level=.. function=.. message="<escaped kv>"
    mc = re.match(r'requestId=(\S+)\s+level=(\w+)\s+function=(\S+)\s+message="(.*)"\s*$', rest)
    if mc:
        tr, lvl, fn, msg = mc.groups()
        msg = msg.replace('\\"', '"')
        d = {"level": lvl, "service": fn, "trace_id": tr}
        d.update(_kv(msg))
        return ts, d
    if rest.startswith("{"):
        try:
            d = json.loads(rest)
            d = {k: v for k, v in d.items()}
            return ts, d
        except Exception:
            return None
    d = {}
    for k, v in KV_RE.findall(rest):
        if v.startswith('"') and v.endswith('"'):
            v = v[1:-1]
        d[k] = v
    return ts, d


def _bool(v):
    return str(v).lower() in ("true", "1", "yes")


def load_log(fid, cap, path):
    out = []
    starts = {}  # trace_id -> identifier tokens seen anywhere in that trace
    events = []
    for line in open(path, encoding="utf-8"):
        p = parse_log_line(line)
        if p:
            events.append(p)
    for ts, d in events:
        tid = d.get("trace_id")
        if tid:
            for k, v in d.items():
                if k in ("trace_id", "pod", "instance") or v in (None, "null"):
                    continue
                starts.setdefault(tid, set()).update(tokens_from(v))
    for ts, d in events:
        ev = d.get("event", "")
        rid = d.get("resource_id")
        if not rid and ev != "record_lookup":
            continue
        tid = d.get("trace_id")
        ids = set(starts.get(tid, set())) if tid else set()
        for k in ("lookup_key", "match_key", "subject_key", "correlation_key", "lookup_value", "email", "customer_email", "requester_email", "owner_email", "matched_value", "customer_reference", "subject_reference", "requester_phone", "phone", "email_hash"):
            v = d.get(k)
            if v and v != "null":
                ids |= tokens_from(v) | (tok_phone(v) if k in ("requester_phone", "phone", "matched_value") else set())
        o = None
        if ev == "record_lookup":
            o = lookup_to_obs(fid, cap, d.get("system"), d["resource_id"], d["record_type"], d["result"], d.get("subject_reference"), ts)
            out.append(o)
            continue
        sysname = system_of(rid)
        if ev == "profile_lookup_completed":
            present = str(d.get("rows")) not in ("0",) and str(d.get("http_status", "200")) != "404"
            o = Obs(fid, cap, "account_service", rid, "USER_PROFILE", "PRESENT" if present else "ABSENT", ids, {}, "", ts)
        elif ev == "index_query_completed":
            hit = (d.get("result") == "hit")
            o = Obs(fid, cap, "search_service", rid, "SEARCH_INDEX_ENTRY", "PRESENT" if hit else "ABSENT", ids, {}, "", ts)
        elif ev in ("connector_config_read_completed", "connector_heartbeat", "connector_config_loaded"):
            en = _bool(d.get("enabled"))
            o = Obs(fid, cap, "integration_service", rid, "DATA_FLOW", "ACTIVE" if en else "DISABLED", ids, {"connector": d.get("connector_name"), "ev": ev}, "", ts)
        elif ev == "restore_policy_read_completed":
            ra = _bool(d.get("restore_allowed")) and _bool(d.get("archive_present", "true"))
            o = Obs(fid, cap, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if ra else "BLOCKED", ids, {}, "", ts)
        elif ev == "restore_candidate_evaluated":
            ra = _bool(d.get("eligible")) and not _bool(d.get("deletion_block"))
            o = Obs(fid, cap, "backup_service", rid, "BACKUP_ARCHIVE", "ACTIVE" if ra else "BLOCKED", ids, {"ev": ev}, "", ts)
        elif ev == "analytics_profile_read_completed":
            has = any(d.get(k) not in (None, "null", "") for k in ("email", "phone", "email_hash", "customer_reference"))
            o = Obs(fid, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "IDENTIFIABLE" if has else "ANONYMIZED", ids, {}, "", ts)
        elif ev == "analytics_identity_scan":
            o = Obs(fid, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "IDENTIFIABLE", ids, {}, "", ts)
        elif ev == "analytics_profile_read":
            has = str(d.get("direct_identifiers", "0")) not in ("0",)
            o = Obs(fid, cap, "analytics_platform", rid, "ANALYTICS_PROFILE", "IDENTIFIABLE" if has else "ANONYMIZED", ids, {}, "", ts)
        elif ev == "contact_lookup_completed" and sysname == "analytics_platform":
            o = Obs(fid, cap, "analytics_platform", rid, "MARKETING_PROFILE", "PRESENT", ids, {"opt_in": d.get("email_opt_in")}, "", ts)
        elif ev == "support_ticket_read_completed":
            direct = any(d.get(k) not in (None, "null", "") for k in ("requester_email", "requester_phone", "requester_name"))
            o = Obs(fid, cap, "support_platform", rid, "SUPPORT_MESSAGE", "IDENTIFIABLE" if direct else "REDACTED", ids, {}, "", ts)
        elif ev == "message_pii_scan":
            o = Obs(fid, cap, "support_platform", rid, "SUPPORT_MESSAGE", "IDENTIFIABLE", ids, {}, "", ts)
        elif ev == "attachment_pii_scan":
            o = Obs(fid, cap, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", ids, {"file": d.get("file")}, "", ts)
        elif ev == "audit_record_read_completed":
            o = Obs(fid, cap, "security_service", rid, "SECURITY_AUDIT_LOG", "PRESENT" if str(d.get("rows", "1")) != "0" else "ABSENT", ids, {"retention_until": d.get("retention_until"), "event": d.get("event_code")}, "", ts)
        elif ev in ("export_metadata_read_completed", "export_download_check_completed"):
            av = _bool(d.get("available"))
            o = Obs(fid, cap, "export_service", rid, "USER_EXPORT", "PRESENT" if av else "ABSENT", ids, {}, "", ts)
        elif ev == "deletion_marker_check":
            o = Obs(fid, cap, "support_platform", rid, "SUPPORT_ATTACHMENT", "ABSENT" if _bool(d.get("marker_found")) else "PRESENT", ids, {"marker": d.get("marker_found")}, "", ts)
        elif ev in ("contact_query_completed", "contact_lookup_completed") and sysname == "support_platform":
            o = Obs(fid, cap, "support_platform", rid, "SUPPORT_ATTACHMENT", "PRESENT", ids, {"replica": True}, "", ts)
        if o is not None:
            out.append(o)
    return out


def load_manifest(dataset_dir):
    rows = list(csv.DictReader(open(os.path.join(dataset_dir, "evidence_files.csv"), encoding="utf-8")))
    return rows


def load_all(dataset_dir, ocr=None):
    obs = []
    for r in load_manifest(dataset_dir):
        fid, cap = r["file_id"], r["captured_at"]
        path = os.path.join(dataset_dir, r["file_path"])
        ext = os.path.splitext(path)[1].lower()
        if ext == ".sql":
            obs += load_sql(fid, cap, path)
        elif ext == ".json":
            obs += load_json(fid, cap, path)
        elif ext == ".log":
            obs += load_log(fid, cap, path)
        elif ext == ".txt":
            obs += load_txt(fid, cap, path)
        elif ocr is not None and ext in (".png", ".pdf"):
            obs += ocr(fid, cap, path)
    return obs
