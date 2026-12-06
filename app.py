#!/usr/bin/env python3
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, abort, flash, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("PKI_DATA_DIR", APP_DIR / "data")).resolve()
BASE = DATA_DIR / "private-pki"
ROOT = BASE / "root"
INTER = BASE / "intermediate"
ISSUED = BASE / "issued"
ROOT_KEY = ROOT / "private/root-ca.key.pem"
ROOT_CERT = ROOT / "certs/root-ca.cert.pem"
SUB_KEY = INTER / "private/sub-ca.key.pem"
SUB_CERT = INTER / "certs/sub-ca.cert.pem"
OPENSSL = shutil.which("openssl")
LOCK = threading.RLock()

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "change-this-secret-in-production")


def run(args):
    if not OPENSSL:
        raise RuntimeError("OpenSSL wurde im Container nicht gefunden.")
    return subprocess.run(
        [str(x) for x in args], check=True, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120
    )


def protect(path):
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def directories():
    for path in (ROOT / "private", ROOT / "certs", INTER / "private",
                 INTER / "certs", INTER / "csr", INTER / "newcerts", ISSUED):
        path.mkdir(parents=True, exist_ok=True)
        if path.name == "private":
            try:
                os.chmod(path, 0o700)
            except OSError:
                pass


def pki_ready():
    return all(p.exists() for p in (ROOT_KEY, ROOT_CERT, SUB_KEY, SUB_CERT,
                                     INTER / "openssl.cnf", INTER / "index.txt", INTER / "serial"))


def create_pki():
    with LOCK:
        directories()
        if pki_ready():
            return
        # Do not silently overwrite an incomplete or existing CA.
        if any(p.exists() for p in (ROOT_KEY, ROOT_CERT, SUB_KEY, SUB_CERT)):
            raise RuntimeError("Unvollständige PKI-Dateien gefunden. Datenvolume prüfen; aus Sicherheitsgründen wird nichts überschrieben.")
        run([OPENSSL, "genrsa", "-out", ROOT_KEY, "4096"])
        run([OPENSSL, "req", "-x509", "-new", "-key", ROOT_KEY, "-sha256",
             "-days", "7300", "-out", ROOT_CERT,
             "-subj", "/C=DE/O=Private PKI/CN=Private Root CA",
             "-addext", "basicConstraints=critical,CA:TRUE,pathlen:1",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-addext", "subjectKeyIdentifier=hash"])
        protect(ROOT_KEY)

        run([OPENSSL, "genrsa", "-out", SUB_KEY, "4096"])
        sub_csr = INTER / "csr/sub-ca.csr.pem"
        run([OPENSSL, "req", "-new", "-key", SUB_KEY, "-out", sub_csr,
             "-subj", "/C=DE/O=Private PKI/CN=Private Intermediate CA"])
        ext = INTER / "sub-ca.ext"
        ext.write_text(
            "basicConstraints=critical,CA:TRUE,pathlen:0\n"
            "keyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid,issuer\n", encoding="utf-8")
        run([OPENSSL, "x509", "-req", "-in", sub_csr, "-CA", ROOT_CERT,
             "-CAkey", ROOT_KEY, "-CAcreateserial", "-out", SUB_CERT,
             "-days", "3650", "-sha256", "-extfile", ext])
        protect(SUB_KEY)

        (INTER / "index.txt").write_text("", encoding="utf-8")
        (INTER / "serial").write_text("1000\n", encoding="ascii")
        config = f"""
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = {INTER.as_posix()}
database = $dir/index.txt
new_certs_dir = $dir/newcerts
certificate = $dir/certs/sub-ca.cert.pem
private_key = $dir/private/sub-ca.key.pem
serial = $dir/serial
default_md = sha256
default_days = 397
policy = policy_any
unique_subject = no
copy_extensions = none
email_in_dn = no

[ policy_any ]
countryName = optional
stateOrProvinceName = optional
organizationName = optional
organizationalUnitName = optional
commonName = supplied
emailAddress = optional

[ server_cert ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
""".strip() + "\n"
        (INTER / "openssl.cnf").write_text(config, encoding="utf-8")
        # Validate chain before exposing the PKI as ready.
        run([OPENSSL, "verify", "-CAfile", ROOT_CERT, "-untrusted", SUB_CERT, SUB_CERT])
        protect(SUB_KEY)


def issue_certificate(raw_ip):
    ip_obj = ipaddress.ip_address(raw_ip.strip())
    if ip_obj.version != 4 or not ip_obj.is_private:
        raise ValueError("Bitte eine private IPv4-Adresse eingeben (z. B. 192.168.1.20).")
    ip = str(ip_obj)
    with LOCK:
        if not pki_ready():
            raise RuntimeError("Bitte zuerst die PKI aufbauen.")
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        folder = ISSUED / ip.replace(".", "_") / stamp
        folder.mkdir(parents=True, exist_ok=False)
        key, csr = folder / "server.key.pem", folder / "server.csr.pem"
        cert, chain, ext = folder / "server.cert.pem", folder / "fullchain.cert.pem", folder / "server.ext"
        run([OPENSSL, "genrsa", "-out", key, "2048"])
        run([OPENSSL, "req", "-new", "-key", key, "-out", csr, "-subj", f"/CN={ip}"])
        ext.write_text(
            "[ server_cert ]\n"
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = IP:{ip}\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n", encoding="utf-8")
        try:
            run([OPENSSL, "ca", "-batch", "-config", INTER / "openssl.cnf",
                 "-extfile", ext, "-extensions", "server_cert", "-in", csr, "-out", cert])
            chain.write_bytes(cert.read_bytes() + SUB_CERT.read_bytes())
            run([OPENSSL, "verify", "-CAfile", ROOT_CERT, "-untrusted", SUB_CERT, cert])
        except Exception:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        protect(key)
        return folder, ip, stamp


def issued_items():
    result = []
    if not ISSUED.exists():
        return result
    for cert in sorted(ISSUED.glob("*/*/server.cert.pem"), reverse=True):
        folder = cert.parent
        result.append({
            "id": folder.name,
            "ip": folder.parent.name.replace("_", "."),
            "created": folder.name,
            "folder": folder,
        })
    return result


@app.route("/")
def index():
    return render_template("index.html", ready=pki_ready(), items=issued_items())


@app.post("/setup")
def setup():
    try:
        create_pki()
        flash("Die Root- und Intermediate-CA sind einsatzbereit.", "success")
    except Exception as exc:
        flash(f"PKI-Aufbau fehlgeschlagen: {exc}", "error")
    return redirect(url_for("index"))


@app.post("/issue")
def issue():
    try:
        folder, ip, stamp = issue_certificate(request.form.get("ip", ""))
        flash(f"Zertifikat für {ip} wurde erstellt und geprüft.", "success")
        return redirect(url_for("download_bundle", ip_folder=ip.replace(".", "_"), stamp=stamp))
    except Exception as exc:
        flash(str(exc), "error")
        return redirect(url_for("index"))


def safe_folder(ip_folder, stamp):
    if not re.fullmatch(r"\d{1,3}_\d{1,3}_\d{1,3}_\d{1,3}", ip_folder) or not re.fullmatch(r"\d{8}_\d{6}_\d{6}", stamp):
        abort(404)
    folder = (ISSUED / ip_folder / stamp).resolve()
    if ISSUED.resolve() not in folder.parents or not folder.is_dir():
        abort(404)
    return folder


@app.get("/download/<ip_folder>/<stamp>")
def download_bundle(ip_folder, stamp):
    folder = safe_folder(ip_folder, stamp)
    archive = folder / "certificate-bundle.zip"
    import zipfile
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("server.key.pem", "server.cert.pem", "fullchain.cert.pem"):
            zf.write(folder / name, arcname=name)
        zf.write(ROOT_CERT, arcname="root-ca.cert.pem")
        zf.write(SUB_CERT, arcname="intermediate-ca.cert.pem")
        zf.writestr("README.txt",
            "Inhalt:\n"
            "- server.key.pem: privater Schlüssel (vertraulich behandeln)\n"
            "- server.cert.pem: Serverzertifikat\n"
            "- fullchain.cert.pem: Serverzertifikat + Intermediate\n"
            "- intermediate-ca.cert.pem: Intermediate CA\n"
            "- root-ca.cert.pem: Root CA (auf Clients als vertrauenswürdig importieren)\n\n"
            "Der private Schlüssel gehört ausschließlich zum Server und darf nicht weitergegeben werden.\n")
    return send_file(archive, as_attachment=True, download_name=f"certificate-{ip_folder.replace('_', '-')}.zip")


@app.get("/download/root-ca")
def download_root():
    if not ROOT_CERT.exists():
        abort(404)
    return send_file(ROOT_CERT, as_attachment=True, download_name="private-root-ca.crt")


@app.get("/health")
def health():
    return {"status": "ok", "pki_ready": pki_ready()}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
