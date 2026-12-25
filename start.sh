#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
echo "Starting SentinelHer Full-Stack Server at http://localhost:8000 ..."
python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
