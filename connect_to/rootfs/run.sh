#!/bin/sh
set -eu
mkdir -p /data
exec python3 /app/connect_to.py
