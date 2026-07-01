"""Provides REST API endpoints and serves the Aegis dashboard."""

from flask import Flask, jsonify, send_from_directory
from flask_cors import CORS
import json
import os

app = Flask(__name__, static_folder=None)
CORS(app)

EVENTS_PATH = "data/events.json"
INCIDENTS_PATH = "data/incidents.json"


def load_json(path):
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return json.load(f)


@app.route("/api/events")
def get_events():
    events = load_json(EVENTS_PATH)
    # return most recent 100, newest first
    return jsonify(events[-100:][::-1])


@app.route("/api/incidents")
def get_incidents():
    incidents = load_json(INCIDENTS_PATH)
    return jsonify(incidents[::-1])  # newest first


@app.route("/api/incidents/<incident_id>")
def get_incident(incident_id):
    incidents = load_json(INCIDENTS_PATH)
    match = next((i for i in incidents if i["id"] == incident_id), None)
    if match:
        return jsonify(match)
    return jsonify({"error": "not found"}), 404


@app.route("/api/status")
def get_status():
    events = load_json(EVENTS_PATH)
    incidents = load_json(INCIDENTS_PATH)
    return jsonify({
        "total_events": len(events),
        "total_incidents": len(incidents),
        "status": "running"
    })

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHBOARD_DIR = os.path.join(BASE_DIR, "dashboard")
STATIC_DIR = os.path.join(DASHBOARD_DIR, "static")


@app.route("/")
def dashboard():
    return send_from_directory(DASHBOARD_DIR, "index.html")


@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(STATIC_DIR, filename)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
