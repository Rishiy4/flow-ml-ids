#===============ML-Based Flow Intrusion Detection System=============================
#====================================OVERVIEW========================================
Overview:
-This project implements a hybrid, Flow-based Network intrusion Detection System(IDS) using:
	-Real time packet capture with scapy
	-Machine learning (RandomForest)
	-Behavioral port-scan detection
	-Severity classification (LOW/MEDUIM/HIGH)
	-Persistent JSON alert Logging
	-FLask Based monitoring dashboard
-The System analyzes live network traffic, extracts flow-level features, performs ML-based anomaly detection, and presents alerts in a real-time dashboard.

#==================================ARCHITECTURE=======================================
	Packet Capture (Scapy)
	        ↓
	Flow Aggregation
	        ↓
	Feature Extraction
	        ↓
	ML Model (RandomForest)
	        ↓
	Severity Classification
	        ↓
	Alert Logging (JSON)
	        ↓
	Flask Monitoring Dashboard

#=====================================FEATURES=======================================
Features:
	-Real time packet capture using Scapy
	-Flow based traffic analysis
	-RandomForest ML-based anomaly detection
	-Probability based severity classification (HIGH/MEDUIM)
	-Behavioral port-scan detection
	-Persistent JSON alert Logging
	-Live web dashboard with severity statistics
	-Dockerized dashboard deployment

#=================================DETECTION=LOGIC==================================
ML Detection:
	-High:Probability >=0.85
	-Meduim:Probability >=0.60
Behavioral Detection:
	-Port scan detected if number of unique ports from same source exceeds threshold.

#================================TECH=STACK======================================
Tools used:
	-Python
	-Scapy
	-Scikit Learn
	-Pandas
	-Flask
	-Docker
	-JSON Logging

#==============================PROJECT==STRUCTURE================================
	flow-ml-ids/
	│
	├── app/
	│   ├── flow_ids.py
	│   └── dashboard.py
	│
	├── models/
	│   ├── flow_ids_model.pkl
	│   └── flow_scaler.pkl
	│
	├── logs/
	│   └── alerts.log
	│
	├── requirements.txt
	├── Dockerfile
	└── README.md

#==============================INSTALLATION======================================
Installation:
	-git clone https://github.com/Rishiy4/flow-ml-ids.git
	-cd flow-ml-ids
	-python -m venv venv
	-source venv/bin/activate
	-pip install -r requirements.txt

IDS Running:
	-sudo -E ./venv/bin/python app/flow_ids.py
Dashboard Running:
	-source venv/bin/activate
	-python app/dashboard.py
	-Dashboard runs at http://127.0.0.1:5000
Running Docker:
	-docker build -t flow-ids .
	-docker run -p 5000:5000 flow-ids
Testing:
	-sudo nmap -sS -A -T5 <target-ip>
	-Above command generates scan traffic

#============================FUTURE==IMPROVEMENTS================================
In Developing Stage Features:
	-Real time WebSocket Streaming
	-Time based alert trend visualization
	-Authentication system
	-REST API for alerts
	-DIstributed IDS Deployment

=================================================================================
