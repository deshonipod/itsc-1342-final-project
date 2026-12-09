# DeShon Harris - Final Project (Incident Response CTF)
import urllib.request
import json
import re
import csv
import io
import base64
import hashlib
from datetime import datetime

# Instructor's public evidence repository (Raw URL)
REPO_BASE_URL = "https://raw.githubusercontent.com/profdan-dc/final-project/main/itsc-1342-cc/"


class IncidentInvestigator:
    def __init__(self, repo_base_url, analyst_badge_id):
        self.repo_base_url = repo_base_url.rstrip("/") + "/"
        self.analyst_badge_id = str(analyst_badge_id).strip()

    def fetch_file(self, filename):
        """Helper method: downloads and returns the raw text of a file from the evidence repo."""
        url = self.repo_base_url + filename
        with urllib.request.urlopen(url) as response:
            return response.read().decode("utf-8")

    def stage1_find_user(self):
        """
        70% Milestone:
        1. Fetch 'network_capture..json' using self.fetch_file() and parse it as JSON.
        2. Use RegEx to locate all leaked SSH keys (ssh-rsa ...).
        3. Filter for the key belonging to the '@sec-ops.local' domain.
        4. Return ONLY the username portion (before the '@').
        """
        try:
            raw_json = self.fetch_file("network_capture..json")
        except urllib.error.HTTPError:
            raw_json = self.fetch_file("network_capture.json")

        packets = json.loads(raw_json)
        pattern = re.compile(r"ssh-rsa\s+\S+\s+([A-Za-z0-9._-]+)@sec-ops\.local")

        for pkt in packets:
            stream = pkt.get("raw_stream", "")
            match = pattern.search(stream)
            if match:
                return match.group(1)

        return None

    def stage2_decode_event(self, username):
        """
        80% Milestone:
        1. Fetch 'user_sessions.csv' using self.fetch_file() and parse it with csv.DictReader(io.StringIO(...)).
        2. Collect all rows belonging to `username` into a list.
        3. Use datetime.strptime() to find the MOST RECENT session for that user.
        4. Base64-decode that session's encoded token and return the decoded Event ID string.
        """
        raw_csv = self.fetch_file("user_sessions.csv")
        reader = csv.DictReader(io.StringIO(raw_csv))
        user_rows = [row for row in reader if row.get("acct_handle", "").strip() == username]

        if not user_rows:
            return None

        most_recent = max(
            user_rows,
            key=lambda r: datetime.strptime(r["login_ts"].strip(), "%Y-%m-%d %H:%M:%S")
        )
        encoded_token = most_recent["b64_blob"].strip()
        decoded_bytes = base64.b64decode(encoded_token)
        return decoded_bytes.decode("utf-8").strip()

    def stage3_parse_log(self, event_id):
        """
        90% Milestone:
        1. Fetch 'auth_server.log' using self.fetch_file().
        2. Find the log line containing `event_id`.
        3. Extract the payload_id value (e.g., EXFIL_KEY_...) from that line.
        4. Extract the log's timestamp and reformat it to 'YYYY-MM-DD' using datetime.
        5. Return a tuple: (secret_key, clean_date)
        """
        raw_log = self.fetch_file("auth_server.log")

        for line in raw_log.splitlines():
            if event_id in line:
                ts_match = re.search(r"\[([A-Za-z]{3}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2})\]", line)
                payload_match = re.search(r"payload_id=([^\s]+)", line)
                if ts_match and payload_match:
                    parsed_dt = datetime.strptime(ts_match.group(1), "%b %d %Y %H:%M:%S")
                    clean_date = parsed_dt.strftime("%Y-%m-%d")
                    secret_key = payload_match.group(1).strip()
                    return (secret_key, clean_date)

        return (None, None)

    def stage4_generate_flag(self, username, event_id, secret_key, clean_date):
        """
        100% Milestone:
        1. Combine the evidence into a single pipe-delimited string:
           f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        2. Return the lowercase SHA-256 hex digest of that string.
        """
        raw_flag = f"{username}|{event_id}|{secret_key}|{clean_date}|{self.analyst_badge_id}"
        return hashlib.sha256(raw_flag.encode("utf-8")).hexdigest().lower()


if __name__ == "__main__":
    # Chain of Custody: Replace "000000" with your college CWID before generating your final report!
    my_badge_id = "100701929"

    inv = IncidentInvestigator(REPO_BASE_URL, my_badge_id)
    user = inv.stage1_find_user()
    evt = inv.stage2_decode_event(user)
    secret, date_str = inv.stage3_parse_log(evt)
    final_flag = inv.stage4_generate_flag(user, evt, secret, date_str)

    print(f"Analyst Badge ID : {my_badge_id}")
    print(f"Compromised User : {user}")
    print(f"Event Reference  : {evt}")
    print(f"Exfiltrated Key  : {secret} (Date: {date_str})")
    print(f"FINAL SHA256 FLAG: {final_flag}")