# DeShon Harris - Final Project Unit Tests
import sys
import os
import hashlib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'code')))
from solution import IncidentInvestigator, REPO_BASE_URL

# Use a standardized dummy badge ID for automated unit testing
TEST_BADGE_ID = "000000"
inv = IncidentInvestigator(REPO_BASE_URL, TEST_BADGE_ID)

# --- STAGE 1 (70% Milestone) ---
user = inv.stage1_find_user()
assert user == "m_vance", f"Stage 1 Failed: Expected 'm_vance', got '{user}'"
print("[PASS] Stage 1 Complete (70% Milestone)")

# --- STAGE 2 (80% Milestone) ---
event_id = inv.stage2_decode_event(user)
assert event_id == "EVT-8492", f"Stage 2 Failed: Expected 'EVT-8492', got '{event_id}'"
print("[PASS] Stage 2 Complete (80% Milestone)")

# --- STAGE 3 (90% Milestone) ---
secret_key, clean_date = inv.stage3_parse_log(event_id)
assert secret_key == "EXFIL_KEY_99X", f"Stage 3 Failed: Expected 'EXFIL_KEY_99X', got '{secret_key}'"
assert clean_date == "2026-11-18", f"Stage 3 Failed: Expected '2026-11-18', got '{clean_date}'"
print("[PASS] Stage 3 Complete (90% Milestone)")

# --- STAGE 4 (100% Milestone) ---
expected_raw = f"m_vance|EVT-8492|EXFIL_KEY_99X|2026-11-18|{TEST_BADGE_ID}"
expected_hash = hashlib.sha256(expected_raw.encode("utf-8")).hexdigest()
actual_hash = inv.stage4_generate_flag(user, event_id, secret_key, clean_date)
assert actual_hash == expected_hash, f"Stage 4 Failed: SHA-256 hash mismatch."
print("[PASS] Stage 4 Complete (100% Milestone)")

print("\nALL UNIT TESTS PASSED - FINAL PROJECT READY FOR CHAIN-OF-CUSTODY EXECUTION!")