#!/bin/bash
# Double-click to start the steglab backend and open the page. Close this window (or press Ctrl+C) to stop it.
cd "$(dirname "$0")/backend" || exit 1
if ! curl -s http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
  ./.venv/bin/python run.py &
  for i in $(seq 1 30); do curl -s http://127.0.0.1:8000/api/health >/dev/null 2>&1 && break; sleep 0.5; done
  trap 'kill $! 2>/dev/null' EXIT
  open "http://127.0.0.1:8000/"
  wait $!
else
  open "http://127.0.0.1:8000/"
fi
