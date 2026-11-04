"""Image / PDF evidence: Tesseract OCR and pdftotext, grounded by the data-catalog link events.

Screenshots show one business record each. The catalog's LINK_RESOURCE_IDENTITY activity (written minutes
after the screenshot was captured) says which resource and person the screenshot is about, so we match them
by time. State hints (blocked / disabled / paused) are read from the OCR text; otherwise the screenshot
is taken as showing the record present with its identifiers visible.
"""
import csv
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime

from .extract import Obs, tokens_from, RID_RE, EMAIL_RE, USER_RE, SYSTEM_OF_PREFIX

_CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".ocr_cache")

PREFIX_TYPE = {
    "account": ("account_service", "USER_PROFILE"), "search": ("search_service", "SEARCH_INDEX_ENTRY"),
    "support": ("support_platform", "SUPPORT_MESSAGE"), "analytics": ("analytics_platform", "ANALYTICS_PROFILE"),
    "export": ("export_service", "USER_EXPORT"), "data_flow": ("integration_service", "DATA_FLOW"),
    "backup": ("backup_service", "BACKUP_ARCHIVE"), "audit_record": ("security_service", "SECURITY_AUDIT_LOG"),
    "tombstone": ("identity_service", "ACCOUNT_TOMBSTONE"), "marketing": ("marketing_platform", "MARKETING_PROFILE"),
    "object": ("object_storage", "SUPPORT_ATTACHMENT"),
}


def _t(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run_text(path):
    os.makedirs(_CACHE_DIR, exist_ok=True)
    key = hashlib.sha1(open(path, "rb").read()).hexdigest()
    cp = os.path.join(_CACHE_DIR, key + ".txt")
    if os.path.exists(cp):
        return open(cp, encoding="utf-8").read()
    if path.lower().endswith(".pdf"):
        txt = subprocess.run(["pdftotext", "-layout", path, "-"], capture_output=True, text=True).stdout
    else:
        txt = subprocess.run(["tesseract", path, "-", "--psm", "6"], capture_output=True, text=True).stdout
    open(cp, "w", encoding="utf-8").write(txt)
    return txt


def _links(dataset):
    out = []
    for a in csv.DictReader(open(os.path.join(dataset, "system_activity.csv"), encoding="utf-8")):
        if a["event_type"] == "LINK_RESOURCE_IDENTITY":
            out.append(a)
    return out


def _state(rtype, text):
    low = text.lower()
    if rtype == "DATA_FLOW":
        return "DISABLED" if re.search(r"paused|disabled|stopped|inactive", low) else "ACTIVE"
    if rtype == "BACKUP_ARCHIVE":
        return "BLOCKED" if re.search(r"restore (blocked|disabled|denied)|blocked", low) else "ACTIVE"
    if rtype == "ANALYTICS_PROFILE":
        return "IDENTIFIABLE"
    if rtype == "SUPPORT_MESSAGE":
        return "IDENTIFIABLE"
    if rtype == "ACCOUNT_TOMBSTONE":
        return "REDACTED"
    return "PRESENT"


def extract_obs(fid, cap, path):
    dataset = os.path.dirname(os.path.dirname(os.path.dirname(path)))
    text = run_text(path)
    out = []
    if path.lower().endswith(".png"):
        for a in _links(dataset):
            if abs((_t(a["event_time"]) - _t(cap)).total_seconds()) <= 1800:
                rid = a["resource_id"]
                prefix = next((p for p in PREFIX_TYPE if rid.startswith(p + "_")), None)
                if not prefix:
                    continue
                system, rtype = PREFIX_TYPE[prefix]
                system = a["target_system"] or system
                ids = tokens_from(a["details"])
                out.append(Obs(fid, cap, system, rid, rtype, _state(rtype, text), ids, {"ocr": True}, "", cap))
        return out
    # PDFs: records that print their own resource / audit reference
    ids_doc = tokens_from(text)
    m = re.search(r"Event reference\s+(audit_record_\w+)", text)
    if m:
        subj = re.search(r"subject reference\s+(user_\d+)", text)
        ru = re.search(r"retain until\s+(\d{1,2} \w{3} \d{4})", text)
        ret = None
        if ru:
            ret = datetime.strptime(ru.group(1), "%d %b %Y").strftime("%Y-%m-%dT23:59:59Z")
        out.append(Obs(fid, cap, "security_service", m.group(1), "SECURITY_AUDIT_LOG", "PRESENT", tokens_from(subj.group(1) if subj else ""), {"retention_until": ret}, "", cap))
    m = re.search(r"support reference\s+\S+\s*/\s*(support_\w+)", text, re.I)
    if m:
        out.append(Obs(fid, cap, "support_platform", m.group(1), "SUPPORT_ATTACHMENT", "PRESENT", ids_doc, {"file": True}, "", cap))
    return out
