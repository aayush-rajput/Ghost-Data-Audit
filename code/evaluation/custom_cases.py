"""Additional evaluation cases written by us (synthetic, in-memory). Run: python3 code/evaluation/custom_cases.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ghost.extract import Obs  # noqa: E402
from ghost import analyze  # noqa: E402

AUD = "2026-09-15T12:00:00Z"
CAP = "2026-09-15T11:00:00Z"


def run(obs_list):
    final = analyze.final_states(obs_list)
    return analyze.build_steps(final, AUD)


def ops(steps):
    return [(s["phase"][:3], s["operation"], s["resource_id"]) for s in steps]


def test_changed_email_marketing_profile_found_by_old_hash():
    # identity link is made through the old email hash; record must still be reported and deleted
    steps = run([Obs("e1", CAP, "analytics_platform", "analytics_1", "MARKETING_PROFILE", "PRESENT", {"h:old"}, {}, "", CAP)])[1]
    assert ("FIN", "REPORT_REMAINING_RECORD", "analytics_1") in ops(steps)
    assert ("REM", "DELETE_RECORD", "analytics_1") in ops(steps)


def test_sync_job_recreates_data_is_active_flow_and_ordered_first():
    inc, steps = run([
        Obs("e1", CAP, "integration_service", "data_flow_1", "DATA_FLOW", "ACTIVE", set(), {}, "", CAP),
        Obs("e1", CAP, "search_service", "search_1", "SEARCH_INDEX_ENTRY", "PRESENT", set(), {}, "", CAP),
    ])
    assert inc
    rem = [s for s in steps if s["phase"] == "REMEDIATION"]
    assert rem[0]["operation"] == "DISABLE_DATA_FLOW"        # disable the flow before deleting downstream copies
    assert [s["step_no"] for s in steps] == list(range(1, len(steps) + 1))


def test_tombstone_with_direct_identifiers_must_be_redacted_not_deleted():
    inc, steps = run([Obs("e1", CAP, "identity_service", "tombstone_1", "ACCOUNT_TOMBSTONE", "IDENTIFIABLE", set(), {}, "", CAP)])
    assert inc and ("REM", "REDACT_RECORD", "tombstone_1") in ops(steps)
    assert not any(s["operation"] == "DELETE_RECORD" for s in steps)


def test_retained_audit_record_is_verified_present_and_complete():
    inc, steps = run([
        Obs("e1", CAP, "account_service", "account_1", "USER_PROFILE", "ABSENT", set(), {}, "", CAP),
        Obs("e1", CAP, "security_service", "audit_record_1", "SECURITY_AUDIT_LOG", "PRESENT", set(), {"retention_until": "2034-01-01T00:00:00Z"}, "", CAP),
    ])
    assert not inc and ("VER", "VERIFY_RECORD_PRESENT", "audit_record_1") in ops(steps)
    assert all(s["evidence_id"] == "e1" for s in steps)      # complete cases cite evidence


def test_replication_drift_replica_still_holds_profile():
    # same capture: primary says gone, failover replica still has it -> remaining record
    inc, steps = run([
        Obs("e1", CAP, "account_service", "account_5", "USER_PROFILE", "ABSENT", set(), {}, "primary", CAP),
        Obs("e1", CAP, "account_service", "account_5", "USER_PROFILE", "PRESENT", set(), {}, "failover", CAP),
    ])
    assert inc and ("FIN", "REPORT_REMAINING_RECORD", "account_5") in ops(steps)


def test_later_evidence_does_not_override_earlier_state():
    old = Obs("e1", "2026-09-10T00:00:00Z", "search_service", "search_9", "SEARCH_INDEX_ENTRY", "PRESENT", set(), {}, "", "2026-09-10T00:00:00Z")
    new = Obs("e2", "2026-09-14T00:00:00Z", "search_service", "search_9", "SEARCH_INDEX_ENTRY", "ABSENT", set(), {}, "", "2026-09-14T00:00:00Z")
    assert run([old, new])[0] is False


def test_non_deletion_requests_are_not_applicable():
    for t in ["The mobile number on my profile is out of date. Please replace it with the new one and leave the account active.",
              "Please remove me from marketing lists only. I still want receipts and service messages for this account.",
              "Can you tell me what personal information you hold about me? This is an information request, not a request to erase it."]:
        assert analyze.is_non_deletion({"request_text": t})
    for t in ["Please remove any remaining copy of my profile.", "Solicito la eliminación permanente de la cuenta asociada a este correo."]:
        assert not analyze.is_non_deletion({"request_text": t})


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
                print("PASS", name)
            except AssertionError as e:
                fails += 1
                print("FAIL", name, e)
    print(f"{len(globals()) and sum(1 for n in globals() if n.startswith('test_')) - fails} passed, {fails} failed")
    sys.exit(1 if fails else 0)
