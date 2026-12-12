#!/usr/bin/env python3
"""
SHIELD live dashboard (Flask).

Starts two ns-3 simulations of the NSFNET (undefended vs SHIELD-protected),
lets the operator launch UDP / TCP SYN / ICMP floods, and streams every
100 ms step to the browser: topology with live link loads, each router's
QMIX decision, side-by-side throughput, metrics and SHAP explanations.

    cd ~/SHIELD/dashboard && ../naveenvirtual/bin/python app.py
    then open http://localhost:5050
Optional env: BIN (bridge binary), PORT (default 5050), SHIELD_RUN (default 21)
"""
import atexit
import os
import queue
import signal
import sys

from flask import Flask, Response, jsonify, render_template, request

from engine import Engine

app = Flask(__name__)
engine = None


def get_engine():
    global engine
    if engine is None:
        engine = Engine(run=int(os.environ.get("SHIELD_RUN", 21)))
        atexit.register(engine.shutdown)
    return engine


def _stop(signum, frame):
    # make sure the two ns-3 server processes die with the dashboard
    if engine is not None:
        engine.shutdown()
    os._exit(0)          # don't wait for the simulation threads


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/config")
def config():
    return jsonify(get_engine().config())


@app.route("/api/attack", methods=["POST"])
def attack():
    try:
        get_engine().launch(request.get_json(force=True))
    except (KeyError, ValueError) as e:
        return jsonify(ok=False, error=str(e)), 400
    return jsonify(ok=True)


@app.route("/api/flash", methods=["POST"])
def flash():
    get_engine().flash_only(request.get_json(force=True))
    return jsonify(ok=True)


@app.route("/api/reset", methods=["POST"])
def reset():
    get_engine().reset()
    return jsonify(ok=True)


@app.route("/api/speed", methods=["POST"])
def speed():
    get_engine().set_speed(request.get_json(force=True)["speed"])
    return jsonify(ok=True)


@app.route("/api/select", methods=["POST"])
def select():
    get_engine().select(request.get_json(force=True)["router"])
    return jsonify(ok=True)


@app.route("/stream")
def stream():
    eng = get_engine()
    q = eng.subscribe()

    def gen():
        try:
            yield "retry: 2000\n\n"
            while True:
                try:
                    yield q.get(timeout=15)
                except queue.Empty:
                    yield ": keep-alive\n\n"
        finally:
            eng.unsubscribe(q)

    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


if __name__ == "__main__":
    get_engine()
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5050)), threaded=True, debug=False)
