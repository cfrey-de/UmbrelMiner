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
  (`libminer.so`) mit **SHA-NI**-Hardwarebeschleunigung. Python ruft sie per
  `ctypes` in Blöcken auf. Das bringt rund **20-30× mehr Hashrate** als reines
  Python. Fehlt die Library, fällt die App automatisch auf einen (langsamen)
  reinen Python-Pfad zurück. Das Dashboard zeigt an, welches Backend aktiv ist
  (`C/SHA-NI`, `C/Scalar` oder `Python`). Die C-Library und der Python-Fallback
  berechnen bit-identische Hashes — das ist verifiziert, damit gefundene Shares
  garantiert vom Pool akzeptiert werden.
- **Stratum-Client**: TCP zum Pool, `mining.subscribe` + `mining.authorize`,
  dann Empfang von `mining.notify`-Jobs und `mining.set_difficulty`.
- **Job → Header**: Aus Coinbase-Teilen + Extranonce wird die Coinbase gebaut,
  daraus über den Merkle-Branch die Merkle-Wurzel, daraus der 80-Byte-Header.
  (Die Byte-Order-Logik ist gegen den echten Bitcoin-Block 100000 verifiziert.)
- **Mining**: Jeder Thread durchsucht den Nonce-Raum mit eigener Extranonce2 und
  reicht jeden Hash ein, der das Pool-Share-Target unterschreitet.
- **Dashboard**: schlanke Web-UI (nur Python-Standardbibliothek), aktualisiert
  sich alle 4 Sekunden, mit Live-Einstellungen und „bester Nullbit-Tiefe" als
  Fortschrittsgefühl.

## Sicherheit / Fairness

Die App läuft als nicht-privilegierter Nutzer im Container. Sie sendet nur an
den konfigurierten Pool und öffnet nur das Dashboard hinter Umbrels app_proxy.
Deine Adresse dient ausschließlich als Login-Name beim Pool — ckpool baut die
Coinbase selbst, du gibst keinen privaten Schlüssel preis.
