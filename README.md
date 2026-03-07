# ML-Based Flow Intrusion Detection System (Flow IDS)

A lightweight **Network Intrusion Detection System (IDS)** that monitors network traffic in real time, detects suspicious behavior using machine learning, and visualizes alerts through a **SOC-style monitoring dashboard**.

This project demonstrates practical security engineering concepts including **packet analysis, flow-based detection, anomaly detection, and threat intelligence enrichment**.

---

# Overview

The system captures live network packets, aggregates them into flows, extracts statistical features, and evaluates them using a trained machine learning model. When suspicious activity is detected, alerts are generated and displayed in a dashboard.

The project also includes behavioral detection for **port scanning attacks** and integrates **IP reputation checks** for enriched security alerts.

---

# Key Features

## Real-Time Network Monitoring
- Packet capture using **Scapy**
- Flow-based traffic aggregation
- Statistical feature extraction from network flows

## Threat Detection
- Machine learning-based anomaly detection
- Behavioral **port scan detection**
- Threat intelligence enrichment (IP reputation)

## SOC Dashboard
- Alert severity visualization
- Interactive charts
- Top attacking IP addresses
- Recent alerts table
- Automatic dashboard refresh

## Alert Logging
- Structured **JSON alert logs**
- Timestamped security events
- Detailed detection information

---

# System Architecture
Network Traffic
│
▼
Packet Capture (Scapy)
│
▼
Flow Aggregation
│
▼
Feature Extraction
│
▼
ML Detection Model
│
▼
Threat Intelligence Lookup
│
▼
Alert Logging
│
▼
SOC Dashboard

---

# Project Structure
flow-ml-ids
│
├── app
│ ├── flow_ids.py # IDS detection engine
│ └── dashboard.py # SOC dashboard
│
├── models
│ ├── flow_ids_model.pkl
│ └── flow_scaler.pkl
│
├── logs # Alert logs
│
├── threat_intel.py # IP reputation checks
├── run.sh # Start IDS + dashboard
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md

---

# Installation

Clone the repository:

    ```bash
    git clone https://github.com/<your-username>/flow-ml-ids.git
    cd flow-ml-ids

create virtual environment:
    python -m venv venv
    source venv/bin/activate

install dependencies:
    pip install -r requirements.txt

---
Running the system:
    ./run.sh
---
Machine Learning Model:

    The intrusion detection model was trained using the CICIDS network intrusion dataset.

    Extracted flow features include:

       -Flow duration
       -Packet count
       -Byte count
       -Average packet size
       -Packets per second
       -Bytes per second

    The trained model predicts the probability of malicious network behavior.
---
Future Improvements:

    Planned enhancements include:

       -Alert timeline visualization
       -Traffic metrics dashboard
       -GeoIP attack visualization
       -Alert correlation engine
       -Threat intelligence feed aggregation
       -Log rotation system
       -Advanced dashboard analytics
---
Technologies Used:

   -Python
   -Scapy
   -scikit-learn
   -Pandas
   -Flask
   -Chart.js
   -Docker
---
License:

   MIT License
---
