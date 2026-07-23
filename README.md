# SHA-256d Solo-Miner — Umbrel Community App

Ein Lern-Miner mit vollständigem Stratum-Client und Web-Dashboard, verpackt als
Umbrel-App. Standardmäßig konfiguriert für **solo.ckpool.org**; die eigene
BTC-Auszahlungsadresse trägt man vor der Nutzung ein.

## Ehrlicher Hinweis vorab

Das ist ein **Lern- und Demonstrationsprojekt**, kein Weg zu Bitcoin. Mit einer
CPU (oder auch mehreren) ist es auf echter Bitcoin-Difficulty praktisch
ausgeschlossen, jemals einen Block zu finden — das Netzwerk rechnet grob
10¹⁵-mal schneller. Der Stromverbrauch übersteigt jeden erwartbaren Gewinn bei
Weitem. Der eigentliche Wert: Man sieht das komplette Stratum-Protokoll und die
Mining-Pipeline echt und live laufen (Verbindung, Job-Empfang, Nonce-Suche,
Share-Berechnung, Submission).

## Installation auf Umbrel

Umbrel-Apps außerhalb des offiziellen Stores installiert man über einen
**Community App Store** — das ist einfach ein Git-Repository mit dieser Struktur:

```
umbrel-app-store.yml            <- Store-Manifest (id: homelab)
homelab-sha256-miner/
  ├── umbrel-app.yml            <- App-Manifest
  ├── docker-compose.yml        <- Services (app_proxy + miner)
  ├── exports.sh                <- (leer)
  └── app/
      ├── Dockerfile            <- Multi-Stage-Build (C-Library + Runtime)
      ├── entrypoint.sh         <- chown /data, dann Privilege-Drop per gosu
      ├── minerlib.c            <- SHA-256d-Hotpath (SHA-NI / skalar)
      └── miner.py              <- Stratum-Client, Steuerung, Dashboard
```

Schritte:

1. Dieses Verzeichnis in ein **eigenes GitHub-Repository** legen (öffentlich).
   Der Ordner `homelab-sha256-miner/` und die `umbrel-app-store.yml` müssen im
   Repo-Wurzelverzeichnis liegen.
2. In umbrelOS: **Einstellungen → App Store → Community App Store hinzufügen**
   (bzw. „Add community store"), dann die GitHub-URL deines Repos eintragen.
3. Der Store „Homelab Apps" erscheint. Dort die App **SHA-256d Solo-Miner**
   installieren.
4. Nach dem Start das App-Icon öffnen → das Dashboard zeigt Verbindungsstatus,
   Hashrate und Shares.

## Konfiguration

Alle Einstellungen sind **live im Dashboard** änderbar — kein Neustart, kein
YAML-Editieren nötig:

- **Start/Stop-Schalter**: hält das Mining an oder nimmt es wieder auf (schließt
  bzw. öffnet dabei auch die Pool-Verbindung).
- **Threads**: Last regeln, während es läuft. Die Änderung greift sofort — es
  werden live Worker gestartet oder beendet.
- **Pool-Host & Port**: bei Änderung baut der Client die Verbindung sauber neu
  auf.
- **BTC-Adresse & Worker-Name**: ebenfalls live; die Adresse dient als Stratum-
  Benutzername.

Gespeicherte Einstellungen landen in `/data/config.json` (persistentes Volume)
und überleben App-Neustarts. Sie haben Vorrang vor den Startwerten aus der
`docker-compose.yml`.

Die Startwerte in `docker-compose.yml` (unter `services → miner → environment`)
dienen nur als Vorbelegung beim allerersten Start:

| Variable      | Bedeutung                                    | Standard                     |
|---------------|----------------------------------------------|------------------------------|
| `BTC_ADDRESS` | Auszahlungsadresse (= Stratum-User)          | eigene bc1q-Adresse eintragen |
| `WORKER_NAME` | Worker-Suffix                                | `umbrel`                     |
| `POOL_URL`    | Stratum-Host                                 | `solo.ckpool.org`            |
| `POOL_PORT`   | Stratum-Port                                 | `3333`                       |
| `THREADS`     | Hash-Threads (leer = alle Kerne)             | leer                         |

## Wie es funktioniert (Kurzfassung)

- **Hash-Backend (C-Library)**: Der heiße Teil — der Nonce-Durchlauf mit
  SHA-256d — läuft nicht in Python, sondern in einer kompilierten C-Library
  (`libminer.so`). Sie wählt zur Laufzeit den schnellsten verfügbaren Pfad:
  - `C/SHA-NI` — x86 mit **SHA-NI**-Befehlen (z. B. Umbrel auf einem PC).
  - `C/NEON x4` — ARM ohne Crypto-Extension (z. B. **Raspberry Pi 4**): vier
    Nonces werden gleichzeitig in 128-Bit-NEON-Registern gehasht.
  - `C/Scalar` — portabler Fallback, wenn keine Beschleunigung greift.
  - `Python` — reiner Python-Pfad, falls `libminer.so` ganz fehlt.

  Python ruft die Library per `ctypes` in Blöcken auf; die Blockgröße wird
  automatisch nachgeregelt (ein Aufruf zielt auf ~0,3 s). Alle Pfade berechnen
  **bit-identische** Hashes — gegen SHA-NI, NEON und den Python-Pfad verifiziert,
  damit gefundene Shares garantiert vom Pool akzeptiert werden. Das aktive
  Backend steht im Dashboard.
- **Stratum-Client**: TCP zum Pool, `mining.subscribe` + `mining.authorize`,
  dann Empfang von `mining.notify`-Jobs und `mining.set_difficulty`.
- **Job → Header**: Aus Coinbase-Teilen + Extranonce wird die Coinbase gebaut,
  daraus über den Merkle-Branch die Merkle-Wurzel, daraus der 80-Byte-Header.
  (Die Byte-Order-Logik ist gegen den echten Bitcoin-Block 100000 verifiziert.)
- **Mining**: Jeder Thread durchsucht den Nonce-Raum mit eigener Extranonce2 und
  reicht jeden Hash ein, der das Pool-Share-Target unterschreitet.
- **Dashboard**: schlanke Web-UI (nur Python-Standardbibliothek). Die Live-Werte
  kommen per **Server-Sent-Events** — die Seite lädt sich nicht mehr komplett neu
  (kein Flackern, weniger Last auf schwacher Hardware; fällt auf Polling zurück,
  falls ein Proxy den Stream puffert). Angezeigt werden u. a. Hashrate, Shares,
  **CPU-Temperatur** (wichtig fürs Throttling am Pi) und die „beste Nullbit-Tiefe"
  samt der **exakt entsprechenden Share-Difficulty** (`DIFF1 / bester Hash`, in
  der C-Lib mitgeführt) als Fortschrittsgefühl.

## Auf einem Raspberry Pi (ohne Umbrel)

Das Image wird von der CI-Pipeline auch für **arm64** gebaut, du musst auf dem
Pi also nichts kompilieren — nur ziehen und starten. Auf dem Pi 4 nutzt die App
automatisch den 4-fach-NEON-Pfad (Backend `C/NEON x4` im Dashboard):

```
docker compose -f docker-compose.raspi.yml up -d
# Dashboard: http://<pi-ip>:8087
```

Vorher in `docker-compose.raspi.yml` die eigene `BTC_ADDRESS` eintragen. Anders
als unter Umbrel gibt es hier keinen app_proxy — der Dashboard-Port wird direkt
veröffentlicht, also nur im vertrauten Heimnetz betreiben. Ohne aktive Kühlung
lohnt ein Blick auf die CPU-Temperatur im Dashboard; bei Throttling die Threads
bewusst kleiner setzen.

## Sicherheit / Fairness

Die App läuft als nicht-privilegierter Nutzer im Container. Sie sendet nur an
den konfigurierten Pool und öffnet nur das Dashboard hinter Umbrels app_proxy.
Deine Adresse dient ausschließlich als Login-Name beim Pool — ckpool baut die
Coinbase selbst, du gibst keinen privaten Schlüssel preis.
