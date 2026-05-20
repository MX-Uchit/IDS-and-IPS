import re
import time
from collections import defaultdict

class IntrusionDetectionSystem:
    def __init__(self):
        # 1. Define regular expression rules for signature scanning
        self.signatures = [
            (re.compile(r"union\s+select", re.IGNORECASE), "SQL Injection Attempt"),
            (re.compile(r"<script.*?>", re.IGNORECASE), "Cross-Site Scripting (XSS) Attempt"),
            (re.compile(r"\.\./\.\./", re.IGNORECASE), "Directory Traversal / Path Traversal")
        ]
        
        # 2. Maintain a state table of packet history per IP
        self.traffic_log = defaultdict(list)
        
        # 3. Define the threshold rules (Max 30 packets within a 3-second window)
        self.MAX_PACKETS = 30
        self.TIME_WINDOW = 3

    def analyze_packet(self, parsed_data: dict) -> dict:
        """
        Examines a parsed network packet dictionary.
        Returns an alert dictionary if malicious activity is found, otherwise None.
        """
        if not parsed_data:
            return None

        src_ip = parsed_data["src_ip"]
        payload = parsed_data["payload"]

        # --- PHASE 1: DEEP PACKET INSPECTION (SIGNATURE MATCHING) ---
        if payload:
            try:
                # Safely attempt to decode raw byte streams to readable text strings
                payload_str = payload.decode('utf-8', errors='ignore')
                for regex_pattern, attack_name in self.signatures:
                    if regex_pattern.search(payload_str):
                        return {"type": "SIGNATURE_MATCH", "msg": attack_name, "ip": src_ip}
            except Exception:
                pass  # Ignore payloads that cannot be interpreted as text data

        # --- PHASE 2: VOLUMETRIC ANALYSIS (ANOMALY RATE LIMITING) ---
        current_time = time.time()
        
        # Prune older packet timestamps outside our sliding evaluation window
        self.traffic_log[src_ip] = [t for t in self.traffic_log[src_ip] if current_time - t < self.TIME_WINDOW]
        
        # Log the current packet event 
        self.traffic_log[src_ip].append(current_time)

        # Check if the frequency violates our threshold boundaries
        if len(self.traffic_log[src_ip]) > self.MAX_PACKETS:
            return {
                "type": "DOS_ATTACK", 
                "msg": f"Rate limit exceeded ({len(self.traffic_log[src_ip])} pkts within window)", 
                "ip": src_ip
            }

        return None  # Traffic is deemed benign