
from pathlib import Path
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from src.packet_analyzer import analyze_pcap
from src.live_monitor import live_monitor

import tempfile
import os

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_FILE = BASE_DIR / "samples" / "sample.pcap"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024


def serialize_analysis(path):
    result = analyze_pcap(path)

    return {
        "total_packets": result["total_packets"],
        "ip_packets": result["ip_packets"],
        "total_bytes": result["total_bytes"],
        "protocols": dict(result["protocols"]),
        "sources": dict(result["sources"].most_common(10)),
        "destinations": dict(result["destinations"].most_common(10)),
        "ports": dict(result["ports"].most_common(10)),
        "rows": result["rows"][-200:],
        "alerts": result["alerts"]
    }


@app.route("/")
def home():
    return render_template("index.html")


# ----------------------------------
# SAMPLE PCAP ANALYSIS
# ----------------------------------

@app.route("/api/sample")
def sample():
    if not SAMPLE_FILE.exists():
        return jsonify({
            "error": "Sample capture not found. Generate it first."
        }), 404

    try:
        return jsonify(serialize_analysis(SAMPLE_FILE))
    except Exception as error:
        return jsonify({"error": str(error)}), 500


# ----------------------------------
# PCAP FILE UPLOAD
# ----------------------------------

@app.route("/api/upload", methods=["POST"])
def upload():
    uploaded = request.files.get("capture")

    if not uploaded or not uploaded.filename:
        return jsonify({
            "error": "Select a capture file first."
        }), 400

    filename = secure_filename(uploaded.filename)

    if not filename.lower().endswith((".pcap", ".pcapng")):
        return jsonify({
            "error": "Only PCAP and PCAPNG files are supported."
        }), 400

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".pcap",
            delete=False
        ) as temp:
            temp_path = temp.name
            uploaded.save(temp_path)

        return jsonify(serialize_analysis(temp_path))

    except Exception as error:
        return jsonify({"error": str(error)}), 400

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)


# ----------------------------------
# LIVE MONITORING - START
# ----------------------------------

@app.route("/api/live/start", methods=["POST"])
def start_live():
    try:
        started = live_monitor.start(interface="wlan0")

        if not started:
            return jsonify({
                "status": "already_running",
                "message": "Live monitoring is already running."
            })

        return jsonify({
            "status": "success",
            "message": "Live monitoring started on wlan0."
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ----------------------------------
# LIVE MONITORING - STOP
# ----------------------------------

@app.route("/api/live/stop", methods=["POST"])
def stop_live():
    try:
        live_monitor.stop()

        return jsonify({
            "status": "success",
            "message": "Live monitoring stopped."
        })

    except Exception as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


# ----------------------------------
# LIVE MONITORING - STATISTICS
# ----------------------------------

@app.route("/api/live/stats")
def live_stats():
    return jsonify(live_monitor.get_stats())


# ----------------------------------
# FILE SIZE ERROR
# ----------------------------------

@app.errorhandler(413)
def file_too_large(error):
    return jsonify({
        "error": "File is larger than the 200 MB upload limit."
    }), 413


# ----------------------------------
# START NETSENTRY SERVER
# ----------------------------------

if __name__ == "__main__":
    print("\nNETSENTRY SECURITY SERVER")
    print("Open: http://127.0.0.1:8504\n")

    app.run(
        host="127.0.0.1",
        port=8504,
        debug=False
    )
