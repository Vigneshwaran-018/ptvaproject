"""
Adaptive SSRF Guardian - Fake Cloud Metadata Server
Mimics AWS EC2 instance metadata service on port 8181.
Run separately: python metadata_server.py
"""

from flask import Flask, jsonify
import json

app = Flask(__name__)

FAKE_ROLE = "ssrf-lab-role"
FAKE_CREDENTIALS = {
    "Code": "Success",
    "LastUpdated": "2026-03-28T10:00:00Z",
    "Type": "AWS-HMAC",
    "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "Token": "FwoGZXIvYXdzEBYaDH7h3PLmk8sOnBMOKyLRAh0G1qX...",
    "Expiration": "2026-03-28T16:00:00Z",
}


@app.route("/")
def index():
    return "EC2 Metadata Service (Simulated)\n", 200


@app.route("/latest/meta-data/")
def meta_root():
    return "ami-id\ninstance-id\niam/\nhostname\nlocal-ipv4\n", 200


@app.route("/latest/meta-data/iam/security-credentials/")
def iam_roles():
    return FAKE_ROLE + "\n", 200


@app.route("/latest/meta-data/iam/security-credentials/<role>")
def iam_credentials(role):
    return jsonify(FAKE_CREDENTIALS)


@app.route("/latest/meta-data/instance-id")
def instance_id():
    return "i-0abcdef1234567890\n", 200


@app.route("/latest/meta-data/hostname")
def hostname():
    return "ip-172-31-42-7.ec2.internal\n", 200


@app.route("/latest/meta-data/local-ipv4")
def local_ipv4():
    return "172.31.42.7\n", 200


if __name__ == "__main__":
    print("[*] Fake Metadata Server starting on port 8181...")
    print("[*] Simulating AWS EC2 Instance Metadata at http://127.0.0.1:8181/")
    app.run(host="0.0.0.0", port=8181, debug=False)
