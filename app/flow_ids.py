from scapy.all import sniff, IP, TCP, UDP
import joblib
import time
from collections import defaultdict
import pandas as pd
import json
import os

from threat_intel import check_ip_reputation, risk_level

# ==============================
# CONFIGURATION
# ==============================

FLOW_TIMEOUT = 3
SCAN_PORT_THRESHOLD = 25

HIGH_PROB_THRESHOLD = 0.85
MEDIUM_PROB_THRESHOLD = 0.60

LOG_FILE = "logs/alerts.log"

# ==============================
# LOAD MODEL
# ==============================

model = joblib.load("models/flow_ids_model.pkl")
scaler = joblib.load("models/flow_scaler.pkl")

# ==============================
# STORAGE
# ==============================

flows = defaultdict(lambda: {
    "packet_count": 0,
    "byte_count": 0,
    "start_time": time.time()
})

source_activity = defaultdict(lambda: {
    "ports": set()
})

total_packets = 0
total_flows = 0

# ==============================
# ALERT LOGGER
# ==============================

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

# ==============================
# FEATURE EXTRACTION
# ==============================

def extract_flow_features(flow):

    duration = time.time() - flow["start_time"]
    packet_count = flow["packet_count"]
    byte_count = flow["byte_count"]

    avg_packet_size = byte_count / packet_count if packet_count else 0
    bytes_per_sec = byte_count / duration if duration else 0
    packets_per_sec = packet_count / duration if duration else 0

    df = pd.DataFrame([{
        "Flow Duration": duration,
        "Total Fwd Packets": packet_count,
        "Total Length of Fwd Packets": byte_count,
        "Average Packet Size": avg_packet_size,
        "Flow Bytes/s": bytes_per_sec,
        "Flow Packets/s": packets_per_sec
    }])

    return df

# ==============================
# PACKET PROCESSING
# ==============================

def process_packet(packet):

    global total_packets
    total_packets += 1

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

    if time.time() - flows[flow_key]["start_time"] > FLOW_TIMEOUT:

        global total_flows
        total_flows += 1

        features = extract_flow_features(flows[flow_key])
        scaled = scaler.transform(features)

        proba = model.predict_proba(scaled)[0][1]

        src_ip = flow_key[0]
        dst_port = flow_key[3]

        source_activity[src_ip]["ports"].add(dst_port)

        reputation_score = check_ip_reputation(src_ip)
        reputation_risk = risk_level(reputation_score)

        # ==============================
        # ML DETECTION
        # ==============================

        if proba >= HIGH_PROB_THRESHOLD:

            severity = "HIGH" if reputation_risk == "HIGH" else "MEDIUM"

            log_alert(
                "ML_DETECTION",
                severity,
                src_ip,
                f"prob={proba:.2f}, dst_port={dst_port}, reputation={reputation_score}"
            )

        elif proba >= MEDIUM_PROB_THRESHOLD:

            log_alert(
                "ML_DETECTION",
                "MEDIUM",
                src_ip,
                f"prob={proba:.2f}, dst_port={dst_port}, reputation={reputation_score}"
            )

        # ==============================
        # PORT SCAN DETECTION
        # ==============================

        port_count = len(source_activity[src_ip]["ports"])

        if port_count > SCAN_PORT_THRESHOLD:

            log_alert(
                "PORT_SCAN",
                "HIGH",
                src_ip,
                f"ports_scanned={port_count}, reputation={reputation_score}"
            )

            source_activity[src_ip]["ports"].clear()

        del flows[flow_key]

# ==============================
# START IDS
# ==============================

print("🔎 Flow IDS Running...")

sniff(iface="wlp0s20f3", prn=process_packet, store=False)
