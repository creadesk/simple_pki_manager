# Privater PKI Manager

Kleine dockerisierte Weboberfläche für eine private Root-CA, eine Intermediate-CA und TLS-Serverzertifikate für private IPv4-Adressen.

## Image bauen
```
docker build . -t simple_pki_manager:v0.0.0
```

## Alternativ: Image herunterladen
```
docker pull ghcr.io/creadesk/simple_pki_manager:latest
    oder:
docker pull codeberg.org/creadesk/simple_pki_manager:latest
```

## Start

Voraussetzung: Docker Engine.

```bash
mkdir -p ./data

docker run -d \
  --name simple_pki_manager \
  --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8080:8080 \
  -v "$(pwd)/data:/data" \
  -e PKI_DATA_DIR=/data \
  -e FLASK_SECRET_KEY="$(openssl rand -hex 32)" \
  -e HOST_UID="$(id -u)" \
  -e HOST_GID="$(id -g)" \
  -e HOST_UNAME="$(id -un)" \
  -e HOST_GNAME="$(id -gn)" \
  simple_pki_manager:v0.0.0
```

Danach lokal im Browser öffnen: <http://127.0.0.1:8080>

1. **PKI jetzt aufbauen** klicken (einmalig, dauert wegen RSA-4096 etwas).
2. Eine private IPv4-Adresse eingeben, z. B. `192.168.1.20`.
3. **Zertifikat erstellen** klicken.
4. Das ZIP-Bundle wird direkt heruntergeladen.

Die Anwendung prüft das ausgestellte Zertifikat gegen Root- und Intermediate-CA.

## Inhalt des Downloads

- `server.key.pem` – privater Schlüssel des Zielservers; vertraulich behandeln.
- `server.cert.pem` – einzelnes Serverzertifikat.
- `fullchain.cert.pem` – Serverzertifikat plus Intermediate.
- `intermediate-ca.cert.pem` – Intermediate-Zertifikat.
- `root-ca.cert.pem` – Root-Zertifikat.
- `README.txt` – kurze Dateierklärung.

Importiere `root-ca.cert.pem` auf den Clients in den Trust Store, damit Zertifikate dieser PKI als vertrauenswürdig gelten. Auf dem Webserver verwendest du normalerweise `server.key.pem` und `fullchain.cert.pem`.



## Sicherheit – bitte beachten

- **Prototyp ohne Login und Rollenmodell.** Der Compose-Port ist absichtlich an `127.0.0.1` gebunden. Nicht ungeprüft auf `0.0.0.0` ändern oder öffentlich erreichbar machen.
- Jeder, der die Weboberfläche erreichen kann, kann Zertifikate ausstellen und die zugehörigen privaten Server-Schlüssel herunterladen.
- Das Volume enthält Root- und Intermediate-CA-Privatschlüssel. Zugriff und Backups streng begrenzen.
- Für produktiven oder gemeinsam genutzten Betrieb fehlen u. a. Authentifizierung, CSRF-Schutz, Audit-Logging, Rate-Limits und ein Härtungs-/Recovery-Konzept.
- Die CA-Privatschlüssel werden unverschlüsselt im Volume gespeichert. Das ist für den einfachen Experiment-Workflow bequem, aber kein HSM- oder produktionsreifes Schlüsselmanagement.

## Technische Hinweise

- Python 3.12, Flask, Gunicorn und OpenSSL 3 aus dem Container-Image.
- Ein Gunicorn-Worker serialisiert die CA-Datenbankzugriffe innerhalb dieses Prozesses.
- Unterstützt werden private IPv4-Adressen; öffentliche IPv4- und IPv6-Adressen werden abgelehnt.
- Standardgültigkeit: Serverzertifikat 397 Tage, Intermediate 10 Jahre, Root 20 Jahre.
