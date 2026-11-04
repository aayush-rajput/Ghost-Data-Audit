"""Case analysis: identity resolution -> state at audit_at -> policy treatment -> ordered steps."""
from __future__ import annotations

import csv
import os
import re
from collections import defaultdict

from .extract import EMAIL_RE, norm_phone

# ---------------------------------------------------------------- policy (deletion_rules.csv)
# data_category -> required action. Loaded from the CSV at runtime; this table only maps a
# category to how the auditor reports/treats it.
OP_ORDER = {
    "REPORT_REMAINING_RECORD": 0, "REPORT_EXPOSED_PII": 1, "REPORT_ACTIVE_DATA_FLOW": 2, "REPORT_RESTORE_RISK": 3,
    "DISABLE_DATA_FLOW": 0, "BLOCK_RESTORE": 1, "DELETE_RECORD": 2, "REDACT_RECORD": 3, "ANONYMIZE_RECORD": 4,
    "VERIFY_RECORD_ABSENT": 0, "VERIFY_RECORD_PRESENT": 1, "VERIFY_RECORD_REDACTED": 2, "VERIFY_RECORD_ANONYMIZED": 3,
    "VERIFY_DATA_FLOW_DISABLED": 4, "VERIFY_RESTORE_BLOCKED": 5,
}
PHASE_ORDER = {"FINDING": 0, "REMEDIATION": 1, "VERIFICATION": 2}
STATE_OF = {
    "REPORT_REMAINING_RECORD": "PRESENT", "REPORT_EXPOSED_PII": "PRESENT", "REPORT_ACTIVE_DATA_FLOW": "ACTIVE",
    "REPORT_RESTORE_RISK": "ACTIVE", "DISABLE_DATA_FLOW": "DISABLED", "BLOCK_RESTORE": "BLOCKED",
    "DELETE_RECORD": "ABSENT", "REDACT_RECORD": "REDACTED", "ANONYMIZE_RECORD": "ANONYMIZED",
    "VERIFY_RECORD_ABSENT": "ABSENT", "VERIFY_RECORD_PRESENT": "PRESENT", "VERIFY_RECORD_REDACTED": "REDACTED",
    "VERIFY_RECORD_ANONYMIZED": "ANONYMIZED", "VERIFY_DATA_FLOW_DISABLED": "DISABLED", "VERIFY_RESTORE_BLOCKED": "BLOCKED",
}


def _case_no(c):
    m = re.search(r"\d+", c["case_id"])
    return int(m.group()) if m else 0


def read_csv(path):
    return list(csv.DictReader(open(path, encoding="utf-8")))


class Identity:
    def __init__(self, user_id, cur):
        self.user_id = user_id
        self.cur = cur
        self.tokens = set()
        self.emails = set()
        self.add(cur["email"], "email")
        self.add(cur["email_hash"], "email_hash")
        self.add(cur["phone"], "phone")
        self.tokens.add("u:" + user_id)

    def add(self, v, kind):
        if not v:
            return
        if kind == "email":
            self.tokens.add("e:" + v.lower())
            self.emails.add(v.lower())
        elif kind == "email_hash":
            self.tokens.add("h:" + v.lower())
        elif kind == "phone":
            d = norm_phone(v)
            if len(d) >= 7:
                self.tokens.add("p:" + d)


class World:
    def __init__(self, dataset_dir, obs):
        self.dir = dataset_dir
        self.obs = obs
        ids = read_csv(os.path.join(dataset_dir, "user_identities.csv"))
        self.users = {r["user_id"]: Identity(r["user_id"], r) for r in ids}
        self.audit = read_csv(os.path.join(dataset_dir, "user_audit_log.csv"))
        self.hist = defaultdict(list)
        for a in self.audit:
            u = self.users.get(a["user_id"])
            if not u:
                continue
            kind = a["field_name"]
            u.add(a["old_value"], kind)
            u.add(a["new_value"], kind)
            self.hist[a["user_id"]].append(a)
        self.by_email = defaultdict(set)
        for u in self.users.values():
            for e in u.emails:
                self.by_email[e].add(u.user_id)
        self.activity = read_csv(os.path.join(dataset_dir, "system_activity.csv"))
        self.rules = {r["data_category"]: r for r in read_csv(os.path.join(dataset_dir, "deletion_rules.csv"))}
        self.index = defaultdict(list)       # token -> obs indices
        for i, o in enumerate(obs):
            for t in o.ids:
                self.index[t].append(i)
        self.token_user = {}
        for u in self.users.values():
            for t in u.tokens:
                self.token_user.setdefault(t, set()).add(u.user_id)
        self.rid_owners = defaultdict(set)
        for o in obs:
            for t in o.ids:
                for u in self.token_user.get(t, ()):
                    self.rid_owners[o.rid].add(u)
        self.act_by_rid = defaultdict(list)
        for a in self.activity:
            self.act_by_rid[a["resource_id"]].append(a)
        self.assigned = defaultdict(set)      # user -> resource ids inferred without identifiers
        self._claimed = set()
        self._owned_cache = {}
        self.nondeletion = set()              # users whose request was classified as non-deletion
        self.links = defaultdict(set)         # user_id -> linked resource ids (data catalog)
        for a in self.activity:
            if a["event_type"] == "LINK_RESOURCE_IDENTITY":
                m = EMAIL_RE.findall(a["details"])
                for u in re.findall(r"user_\d+", a["details"]):
                    self.links[u].add(a["resource_id"])

    def prepare(self, cases):
        """Case-set level inference: non-deletion classification and identifier-free resource assignment.

        Some records carry no identifier at all (a 404 account lookup, an already-anonymized analytics
        profile). Their owner is recovered from the deletion worker's activity: the record's event happens
        on the day the case was reported, it is not owned by anyone else, and cases sharing a day are
        matched in stable (user id) order.
        """
        for a in self.activity:
            if a["event_type"] == "CLASSIFY_REQUEST" and "non-deletion" in a["details"]:
                for u in self.rid_owners.get(a["resource_id"], ()):
                    self.nondeletion.add(u)
        live = []
        for c in cases:
            u = self.resolve(c["email"])
            c["_user"] = u
            if u and not is_non_deletion(c, self):
                live.append((int(u.split("_")[1]) if u.split("_")[1].isdigit() else 0, u, c))
        live.sort(key=lambda x: (_case_no(x[2]), x[1]))
        in_evidence = defaultdict(list)
        for o in self.obs:
            in_evidence[o.rid].append(o)

        def pool(system, evtypes, day, state=None):
            out = {}
            for a in self.activity:
                if a["target_system"] == system and a["event_type"] in evtypes and a["event_time"][:10] == day:
                    rid = a["resource_id"]
                    if self.rid_owners.get(rid) or rid in self._claimed:
                        continue
                    if state and not any(o.state == state for o in in_evidence.get(rid, [])):
                        continue
                    if rid not in out or a["event_time"] < out[rid]:
                        out[rid] = a["event_time"]
            return out

        self._claimed = set()

        # phase 1: accounts (every case has exactly one)
        from datetime import datetime, timedelta
        def window(audit_at):
            t = datetime.fromisoformat(audit_at.replace("Z", "+00:00"))
            f = "%Y-%m-%dT%H:%M:%SZ"
            return (t - timedelta(days=3)).strftime(f), (t + timedelta(days=3)).strftime(f)
        groups = defaultdict(list)
        for _, u, c in live:
            if not any(self.obs[i].system == "account_service" for i in self._idx(u)) and not any(r.startswith("account_") for r in self.links.get(u, ())):
                groups[(c["audit_at"], c["reported_at"][:10])].append((u, c))
        for (audit_at, day), lst in sorted(groups.items()):
            lo, hi = window(audit_at)
            cand = pool("account_service", {"DELETE_RECORD"}, day)
            near = {r: t for r, t in cand.items() if any(lo <= o.cap <= hi for o in in_evidence.get(r, []))}
            silent = {r: t for r, t in cand.items() if r not in in_evidence}
            use = near if len(near) >= len(lst) else {**near, **silent}
            ordered = [r for r, t in sorted(use.items(), key=lambda x: x[1])]
            for (u, c), rid in zip(lst, ordered):
                self.assigned[u].add(rid)
                self._claimed.add(rid)
        self._owned_cache = {}

    def prepare_analytics(self, cases, status_of):
        """Phase 2: an already-anonymized analytics profile only belongs to cases that otherwise look compliant."""
        live = []
        for c in cases:
            u = c.get("_user")
            if u and not is_non_deletion(c, self) and status_of.get(c["case_id"]) == "COMPLETE_LIKE":
                live.append((int(u.split("_")[1]) if u.split("_")[1].isdigit() else 0, u, c))
        live.sort(key=lambda x: (_case_no(x[2]), x[1]))
        in_evidence = defaultdict(list)
        for o in self.obs:
            in_evidence[o.rid].append(o)
        bydate = defaultdict(list)
        for _, u, c in live:
            if not any(self.obs[i].system == "analytics_platform" for i in self._idx(u)) and not any(r.startswith("analytics_") for r in self.assigned.get(u, ())):
                bydate[c["reported_at"][:10]].append((u, c))
        for day, lst in bydate.items():
            cand = {}
            for a in self.activity:
                if a["target_system"] == "analytics_platform" and a["event_type"] == "ANONYMIZE_RECORD" and a["event_time"][:10] == day:
                    rid = a["resource_id"]
                    if self.rid_owners.get(rid) or rid in self._claimed:
                        continue
                    if not any(o.state == "ANONYMIZED" for o in in_evidence.get(rid, [])):
                        continue
                    cand[rid] = a["event_time"]
            ordered = [r for r, t in sorted(cand.items(), key=lambda x: x[1])]
            for (u, c), rid in zip(lst, ordered):
                self.assigned[u].add(rid)
                self._claimed.add(rid)
        self._owned_cache = {}

    def _idx(self, user):
        idx = set()
        for t in self.users[user].tokens:
            idx.update(self.index.get(t, []))
        return idx

    def _owned_rids(self, user):
        return {self.obs[i].rid for i in self._idx(user)} | self.links.get(user, set()) | self.assigned.get(user, set())

    def resolve(self, email):
        e = email.strip().lower()
        c = self.by_email.get(e, set())
        if not c:
            return None
        if len(c) > 1:  # prefer current
            cur = [u for u in c if self.users[u].cur["email"].lower() == e]
            if cur:
                return cur[0]
        return sorted(c)[0]


def obs_time(o):
    return o.at or o.cap


def collect(world, user, audit_at):
    """All observations linked to the user visible at audit_at."""
    ident = world.users[user]
    idx = set()
    for t in ident.tokens:
        idx.update(world.index.get(t, []))
    # Ownership is time-independent (an identifier seen in any file ties the resource to the
    # person); *state* is time-gated to audit_at below.
    owned = {world.obs[i].rid for i in idx} | world.links.get(user, set()) | world.assigned.get(user, set())
    owned.discard("?")
    visible, universe = [], {}
    for o in world.obs:
        if o.rid not in owned:
            continue
        prev = universe.get(o.rid)
        if prev is None or (o.cap, obs_time(o)) > (prev.cap, obs_time(prev)):
            universe[o.rid] = o
        if o.cap <= audit_at and obs_time(o) <= audit_at:
            visible.append(o)
    return visible, universe


COMPLIANT = {"USER_PROFILE": "ABSENT", "SEARCH_INDEX_ENTRY": "ABSENT", "USER_EXPORT": "ABSENT", "MARKETING_PROFILE": "ABSENT",
             "SUPPORT_ATTACHMENT": "ABSENT", "SUPPORT_MESSAGE": "REDACTED", "ANALYTICS_PROFILE": "ANONYMIZED", "ACCOUNT_TOMBSTONE": "REDACTED",
             "DATA_FLOW": "DISABLED", "BACKUP_ARCHIVE": "BLOCKED", "SECURITY_AUDIT_LOG": "PRESENT", "LEGAL_HOLD_RECORD": "PRESENT"}


SEVERITY = {"PRESENT": 3, "IDENTIFIABLE": 3, "ACTIVE": 3, "ABSENT": 0, "ANONYMIZED": 0, "REDACTED": 0, "DISABLED": 0, "BLOCKED": 0}


def final_states(obs_list):
    """Latest capture wins per (system,rid); within the same capture the least-compliant copy wins."""
    by = defaultdict(list)
    for o in obs_list:
        by[(o.system, o.rid)].append(o)
    out = {}
    for k, lst in by.items():
        lst.sort(key=lambda o: (o.cap, obs_time(o)))
        last_cap = lst[-1].cap
        group = [o for o in lst if o.cap == last_cap]
        # inside one capture, most recent observation time first, then worst-case copy
        group.sort(key=lambda o: (obs_time(o), SEVERITY.get(o.state, 0)))
        top_t = obs_time(group[-1])
        cand = [o for o in group if obs_time(o) == top_t]
        cand.sort(key=lambda o: SEVERITY.get(o.state, 0))
        out[k] = cand[-1]
    return out


def step(phase, system, rid, op, evid):
    return {"phase": phase, "system_id": system, "resource_id": rid, "operation": op, "state": STATE_OF[op], "evidence_id": evid}


def plan_for(o, audit_at):
    """Return (finding_op, remediation_op, verify_op) for a final-state observation."""
    t, s = o.rtype, o.state
    if t == "USER_PROFILE":
        return ("REPORT_REMAINING_RECORD", "DELETE_RECORD", "VERIFY_RECORD_ABSENT") if s == "PRESENT" else (None, None, "VERIFY_RECORD_ABSENT")
    if t in ("SEARCH_INDEX_ENTRY", "USER_EXPORT", "MARKETING_PROFILE", "SUPPORT_ATTACHMENT", "CACHE_ENTRY"):
        return ("REPORT_REMAINING_RECORD", "DELETE_RECORD", "VERIFY_RECORD_ABSENT") if s == "PRESENT" else (None, None, "VERIFY_RECORD_ABSENT")
    if t in ("SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG", "ACCOUNT_TOMBSTONE"):
        return ("REPORT_EXPOSED_PII", "REDACT_RECORD", "VERIFY_RECORD_REDACTED") if s == "IDENTIFIABLE" else (None, None, "VERIFY_RECORD_REDACTED")
    if t == "ANALYTICS_PROFILE":
        return ("REPORT_EXPOSED_PII", "ANONYMIZE_RECORD", "VERIFY_RECORD_ANONYMIZED") if s == "IDENTIFIABLE" else (None, None, "VERIFY_RECORD_ANONYMIZED")
    if t == "DATA_FLOW":
        return ("REPORT_ACTIVE_DATA_FLOW", "DISABLE_DATA_FLOW", "VERIFY_DATA_FLOW_DISABLED") if s == "ACTIVE" else (None, None, "VERIFY_DATA_FLOW_DISABLED")
    if t == "BACKUP_ARCHIVE":
        return ("REPORT_RESTORE_RISK", "BLOCK_RESTORE", "VERIFY_RESTORE_BLOCKED") if s == "ACTIVE" else (None, None, "VERIFY_RESTORE_BLOCKED")
    if t == "SECURITY_AUDIT_LOG":
        ru = o.meta.get("retention_until")
        if ru and ru < audit_at:
            return ("REPORT_REMAINING_RECORD", "DELETE_RECORD", "VERIFY_RECORD_ABSENT")
        return (None, None, "VERIFY_RECORD_PRESENT") if s != "ABSENT" else (None, None, None)
    if t == "LEGAL_HOLD_RECORD":
        return (None, None, "VERIFY_RECORD_PRESENT")
    return (None, None, None)


def order_key(s):
    return (OP_ORDER[s["operation"]], s["system_id"], s["resource_id"])


def build_steps(final, audit_at):
    findings, rems, vers = [], [], []
    for (system, rid), o in final.items():
        f, r, v = plan_for(o, audit_at)
        if f:
            findings.append(step("FINDING", system, rid, f, o.file_id))
            rems.append(step("REMEDIATION", system, rid, r, ""))
        if v:
            vers.append((system, rid, v, o))
    incomplete = bool(findings)
    verif = []
    for system, rid, v, o in vers:
        verif.append(step("VERIFICATION", system, rid, v, "" if incomplete else o.file_id))
    for lst in (findings, rems, verif):
        lst.sort(key=order_key)
    allsteps = findings + rems + verif
    for i, s in enumerate(allsteps, 1):
        s["step_no"] = i
    return incomplete, allsteps


import re as _re

_NEG = _re.compile(r"(not asking (for|to)|not a request to|do(n't| not) (close|delete|remove|erase)|without removing|leave (the |my )?(account|profile)|keep the account|continue using|marketing lists only|information request|replace it with|misspelled|change the email|stop the promotional|resetting the login|(need|send me|give me|want|get) (a )?copy of (the|last|my)|download my account|portable format)", _re.I)


def is_non_deletion(case, world=None):
    """Request intent: intake classification (activity joined through evidence) first, then explicit non-deletion wording."""
    if world is not None and case.get("_user") in world.nondeletion:
        return True
    return bool(_NEG.search(case["request_text"]))


def covering_file(audit_at, system):
    from .extract import COVER
    best = None
    for fid, cap, snap, sysname in COVER:
        if sysname == system and cap <= audit_at and snap <= audit_at:
            if best is None or (cap, snap) > (best[1], best[2]):
                best = (fid, cap, snap)
    return best[0] if best else ""


def analyze_case(world, case, phase=0):
    user = case.get("_user") or world.resolve(case["email"])
    audit_at = case["audit_at"]
    case["_user"] = user
    if user is not None and is_non_deletion(case, world):
        return "NOT_APPLICABLE", [], user
    if user is None:
        return "INCOMPLETE", [], None
    visible, universe = collect(world, user, audit_at)
    final = final_states(visible)
    for rid, o in universe.items():
        if (o.system, rid) not in final:
            from dataclasses import replace
            cov = covering_file(audit_at, o.system) if o.rtype == "USER_PROFILE" else ""
            final[(o.system, rid)] = replace(o, state=COMPLIANT.get(o.rtype, o.state), file_id=cov, ids=set())
    # accounts known only from the deletion worker activity (no evidence record at all)
    for rid in world.assigned.get(user, ()):
        if rid.startswith("account_") and ("account_service", rid) not in final:
            from .extract import Obs
            final[("account_service", rid)] = Obs(covering_file(audit_at, "account_service"), audit_at, "account_service", rid, "USER_PROFILE", "ABSENT")
        if rid.startswith("analytics_") and ("analytics_platform", rid) not in final:
            from .extract import Obs
            final[("analytics_platform", rid)] = Obs("", audit_at, "analytics_platform", rid, "ANALYTICS_PROFILE", "ANONYMIZED")
    incomplete, steps = build_steps(final, audit_at)
    return ("INCOMPLETE" if incomplete else "COMPLETE"), steps, user
