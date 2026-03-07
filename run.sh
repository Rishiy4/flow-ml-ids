#!/bin/bash

echo "🚀 Starting Flow IDS System..."

pkill -f flow_ids.py 2>/dev/null
pkill -f dashboard.py 2>/dev/null

fuser -k 5000/tcp 2>/dev/null

source venv/bin/activate

echo "🔎 Starting Flow IDS..."
venv/bin/python app/flow_ids.py &

sleep 2

echo "📊 Starting Dashboard..."
venv/bin/python app/dashboard.py &

echo "✅ System running!"
echo "Dashboard: http://localhost:5000"

wait
