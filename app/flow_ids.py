from scapy.all import sniff, IP, TCP, UDP
import joblib
import time
from collections import defaultdict
import pandas as pd
import json
import os

# ====================================
# CONFIGURATION
# ====================================

FLOW_TIMEOUT = 3
SCAN_PORT_THRESHOLD = 10

HIGH_PROB_THRESHOLD = 0.85
MEDIUM_PROB_THRESHOLD = 0.60

LOG_FILE = "logs/alerts.log"

# ====================================
# LOAD MODEL + SCALER
# ====================================

model = joblib.load("models/flow_ids_model.pkl")
scaler = joblib.load("models/flow_scaler.pkl")

# ====================================
# STORAGE STRUCTURES
# ====================================

flows = defaultdict(lambda: {
    "packet_count": 0,
    "byte_count": 0,
    "start_time": time.time()
})

source_activity = defaultdict(lambda: {
    "ports": set()
})

# ====================================
# LOGGING FUNCTION
# ====================================

def log_alert(alert_type, severity, src_ip, details):

    entry = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "type": alert_type,
        "severity": severity,
        "source": src_ip,
        "details": details
    }

    os.makedirs("logs", exist_ok=True)

    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

# ====================================
# FEATURE EXTRACTION
# ====================================

def extract_flow_features(flow):

    duration = time.time() - flow["start_time"]
    packet_count = flow["packet_count"]
    byte_count = flow["byte_count"]

    avg_packet_size = byte_count / packet_count if packet_count > 0 else 0
    bytes_per_sec = byte_count / duration if duration > 0 else 0
    packets_per_sec = packet_count / duration if duration > 0 else 0

    data = pd.DataFrame([{
        "Flow Duration": duration,
        "Total Fwd Packets": packet_count,
        "Total Length of Fwd Packets": byte_count,
        "Average Packet Size": avg_packet_size,
        "Flow Bytes/s": bytes_per_sec,
        "Flow Packets/s": packets_per_sec
    }])

    return data

# ====================================
# PACKET PROCESSING
# ====================================

def process_packet(packet):

    if IP not in packet:
        return

    proto = 0
    sport = 0
    dport = 0

    if TCP in packet:
        proto = 6
        sport = packet[TCP].sport
        dport = packet[TCP].dport
    elif UDP in packet:
        proto = 17
        sport = packet[UDP].sport
        dport = packet[UDP].dport

    flow_key = (
        packet[IP].src,
        packet[IP].dst,
        sport,
        dport,
        proto
    )

    flows[flow_key]["packet_count"] += 1
    flows[flow_key]["byte_count"] += len(packet)

    # Evaluate flow after timeout
    if time.time() - flows[flow_key]["start_time"] > FLOW_TIMEOUT:

        features = extract_flow_features(flows[flow_key])
        scaled = scaler.transform(features)
        proba = model.predict_proba(scaled)[0][1]

        src_ip = flow_key[0]
        dst_port = flow_key[3]

        source_activity[src_ip]["ports"].add(dst_port)

        # ==============================
        # ML-Based Severity
        # ==============================

        if proba >= HIGH_PROB_THRESHOLD:
            print(f"🚨 HIGH ALERT from {src_ip} (prob={proba:.2f})")
            log_alert("ML_DETECTION", "HIGH", src_ip,
                      f"High probability traffic ({proba:.2f})")

        elif proba >= MEDIUM_PROB_THRESHOLD:
            print(f"⚠️ MEDIUM ALERT from {src_ip} (prob={proba:.2f})")
            log_alert("ML_DETECTION", "MEDIUM", src_ip,
                      f"Suspicious traffic ({proba:.2f})")

        # ==============================
        # Behavioral Scan Detection
        # ==============================

        port_count = len(source_activity[src_ip]["ports"])

        if port_count > SCAN_PORT_THRESHOLD:
            print(f"🚨 SCAN DETECTED from {src_ip}")
            log_alert("PORT_SCAN", "HIGH", src_ip,
                      f"{port_count} ports targeted")

            source_activity[src_ip]["ports"].clear()

        del flows[flow_key]

# ====================================
# START IDS
# ====================================

print("🔎 Flow IDS Running...")
sniff(prn=process_packet, store=False)
