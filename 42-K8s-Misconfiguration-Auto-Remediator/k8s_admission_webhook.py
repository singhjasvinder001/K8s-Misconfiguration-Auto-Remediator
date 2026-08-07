#!/usr/bin/env python3
"""
42 - K8s Misconfiguration Auto-Remediator
Flask/JSON admission webhook validating pod specs.
Blocks privileged, hostNetwork, hostPID, hostPath, and containers running as root.
"""

import json
import sys
from flask import Flask, request, jsonify

app = Flask(__name__)

REJECTED_REASONS = []


def validate_pod_spec(pod: dict) -> dict:
    global REJECTED_REASONS
    REJECTED_REASONS = []
    spec = pod.get("spec", {})
    containers = spec.get("containers", []) + spec.get("initContainers", [])

    if spec.get("hostNetwork"):
        REJECTED_REASONS.append("hostNetwork is not allowed")
    if spec.get("hostPID"):
        REJECTED_REASONS.append("hostPID is not allowed")
    if spec.get("hostIPC"):
        REJECTED_REASONS.append("hostIPC is not allowed")

    for vol in spec.get("volumes", []):
        if "hostPath" in vol:
            REJECTED_REASONS.append(f"hostPath volume '{vol['name']}' is not allowed")

    for ctr in containers:
        if ctr.get("securityContext", {}).get("privileged"):
            REJECTED_REASONS.append(f"Container '{ctr['name']}' has privileged=true")
        if ctr.get("securityContext", {}).get("runAsRoot") or (
            ctr.get("securityContext", {}).get("runAsUser") == 0
        ):
            REJECTED_REASONS.append(f"Container '{ctr['name']}' runs as root")
        if ctr.get("securityContext", {}).get("allowPrivilegeEscalation"):
            REJECTED_REASONS.append(
                f"Container '{ctr['name']}' allows privilege escalation"
            )

    if REJECTED_REASONS:
        return {
            "allowed": False,
            "status": {
                "status": "Failure",
                "message": "; ".join(REJECTED_REASONS),
                "reason": "Forbidden",
                "code": 403,
            },
        }
    return {"allowed": True}


@app.route("/validate", methods=["POST"])
def validate():
    body = request.get_json()
    if not body:
        return jsonify({"error": "invalid request body"}), 400

    request_obj = body.get("request", {})
    object_spec = request_obj.get("object", {})

    if object_spec.get("kind") != "Pod":
        return jsonify({"response": {"allowed": True, "uid": request_obj.get("uid")}})

    result = validate_pod_spec(object_spec)
    result["uid"] = request_obj.get("uid")
    return jsonify({"response": result})


@app.route("/healthz")
def healthz():
    return "OK"


def main():
    app.run(host="0.0.0.0", port=8443, ssl_context="adhoc")


if __name__ == "__main__":
    main()
