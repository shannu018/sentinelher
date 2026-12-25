@echo off
cd /d "%~dp0"
echo Starting SentinelHer Full-Stack Server at http://localhost:8000 ...
echo API Docs: http://localhost:8000/docs
echo Prometheus Metrics: http://localhost:8000/metrics
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
