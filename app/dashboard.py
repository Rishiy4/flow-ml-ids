from flask import Flask, render_template_string
import json
import os
from collections import Counter

app = Flask(__name__)

LOG_FILE = "logs/alerts.log"

HTML = """
<!doctype html>
<html>
<head>
<title>Flow IDS Dashboard</title>

<meta http-equiv="refresh" content="10">

<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

<style>

body{
font-family: Arial;
background:#111;
color:white;
padding:20px;
}

table{
border-collapse: collapse;
width:100%;
margin-top:20px;
}

th,td{
padding:8px;
border:1px solid #444;
text-align:center;
}

th{
background:#222;
}

.HIGH{
color:red;
font-weight:bold;
}

.MEDIUM{
color:orange;
font-weight:bold;
}

</style>

</head>

<body>

<h1>🚨 Flow IDS Dashboard</h1>

<h3>Total Alerts: {{total}}</h3>
<p class="HIGH">High: {{high}}</p>
<p class="MEDIUM">Medium: {{medium}}</p>

<h2>Top Attacking IPs</h2>

<table>
<tr>
<th>IP</th>
<th>Alerts</th>
</tr>

{% for ip,count in attackers %}
<tr>
<td>{{ip}}</td>
<td>{{count}}</td>
</tr>
{% endfor %}

</table>

<h2>Recent Alerts</h2>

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
<td>{{alert.timestamp}}</td>
<td>{{alert.type}}</td>
<td class="{{alert.severity}}">{{alert.severity}}</td>
<td>{{alert.source}}</td>
<td>{{alert.details}}</td>
</tr>

{% endfor %}

</table>

</body>
</html>
"""

def load_alerts():

    alerts=[]

    if os.path.exists(LOG_FILE):

        with open(LOG_FILE) as f:
            for line in f:
                alerts.append(json.loads(line))

    alerts=list(reversed(alerts))
    alerts=alerts[:50]

    total=len(alerts)

    high=sum(1 for a in alerts if a["severity"]=="HIGH")
    medium=sum(1 for a in alerts if a["severity"]=="MEDIUM")

    sources=[a["source"] for a in alerts]

    attackers=Counter(sources).most_common(5)

    return alerts,total,high,medium,attackers


@app.route("/")
def index():

    alerts,total,high,medium,attackers=load_alerts()

    return render_template_string(
        HTML,
        alerts=alerts,
        total=total,
        high=high,
        medium=medium,
        attackers=attackers
    )


if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000)
