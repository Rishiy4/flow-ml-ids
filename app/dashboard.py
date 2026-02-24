from flask import Flask, render_template_string
import json
import os

app = Flask(__name__)

LOG_FILE = "logs/alerts.log"

HTML = """
<!doctype html>
<html>
<head>
    <title>Flow IDS Dashboard</title>
    <meta http-equiv="refresh" content="5">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body {
            font-family: Arial;
            background-color: #111;
            color: white;
            padding: 20px;
        }

        h1 {
            margin-bottom: 20px;
        }

        .stats {
            display: flex;
            gap: 40px;
            align-items: center;
            margin-bottom: 30px;
        }

        table {
            border-collapse: collapse;
            width: 100%;
            margin-top: 20px;
        }

        th, td {
            padding: 8px;
            border: 1px solid #444;
            text-align: center;
        }

        th {
            background-color: #222;
        }

        tr:nth-child(even) {
            background-color: #1a1a1a;
        }

        .HIGH {
            color: red;
            font-weight: bold;
        }

        .MEDIUM {
            color: orange;
            font-weight: bold;
        }

        canvas {
            background: #1a1a1a;
            padding: 10px;
            border-radius: 8px;
        }
    </style>
</head>

<body>

<h1>🚨 Flow IDS Dashboard</h1>

<div class="stats">
    <div>
        <h3>Total Alerts: {{ total }}</h3>
        <p class="HIGH">High: {{ high }}</p>
        <p class="MEDIUM">Medium: {{ medium }}</p>
    </div>

    <canvas id="severityChart" width="300" height="300"></canvas>
</div>

<canvas id="barChart" width="600" height="250"></canvas>

<table>
    <tr>
        <th>Timestamp</th>
        <th>Type</th>
        <th>Severity</th>
        <th>Source</th>
        <th>Details</th>
    </tr>
    {% for alert in alerts %}
    <tr>
        <td>{{ alert.timestamp }}</td>
        <td>{{ alert.type }}</td>
        <td class="{{ alert.severity }}">{{ alert.severity }}</td>
        <td>{{ alert.source }}</td>
        <td>{{ alert.details }}</td>
    </tr>
    {% endfor %}
</table>

<script>
    const severityData = {
        labels: ["High", "Medium"],
        datasets: [{
            data: [{{ high }}, {{ medium }}],
            backgroundColor: ["red", "orange"]
        }]
    };

    new Chart(document.getElementById("severityChart"), {
        type: "pie",
        data: severityData
    });

    const barData = {
        labels: ["High", "Medium"],
        datasets: [{
            label: "Alert Count",
            data: [{{ high }}, {{ medium }}],
            backgroundColor: ["red", "orange"]
        }]
    };

    new Chart(document.getElementById("barChart"), {
        type: "bar",
        data: barData
    });
</script>

</body>
</html>
"""

def load_alerts():

    alerts = []

    if os.path.exists(LOG_FILE):
        with open(LOG_FILE) as f:
            for line in f:
                alerts.append(json.loads(line))

    alerts.reverse()

    total = len(alerts)
    high = sum(1 for a in alerts if a["severity"] == "HIGH")
    medium = sum(1 for a in alerts if a["severity"] == "MEDIUM")

    return alerts, total, high, medium

@app.route("/")
def index():

    alerts, total, high, medium = load_alerts()

    return render_template_string(
        HTML,
        alerts=alerts,
        total=total,
        high=high,
        medium=medium
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
