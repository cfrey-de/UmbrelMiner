#!/usr/bin/env python3
# ============================================================================
#  ckpool-miner v2  --  SHA-256d Solo-Miner mit Stratum-Client, Web-Dashboard
#                       UND Live-Konfiguration ueber die Weboberflaeche.
# ----------------------------------------------------------------------------
#  Neu gegenueber v1: Threads, Pool, Adresse/Worker und ein Start/Stop-Schalter
#  lassen sich zur Laufzeit im Dashboard aendern. Die Einstellungen werden in
#  /data/config.json gespeichert und ueberleben App-Neustarts.
#
#  LERNPROJEKT. Auf echter Bitcoin-Difficulty findet eine CPU praktisch nie
#  einen Block. Der Wert liegt im Sichtbarmachen des kompletten Ablaufs.
# ============================================================================

import os, sys, json, socket, time, struct, hashlib, threading, binascii, ctypes, html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ------------------------------- C-Library (Hotpath) -----------------------
# Der eigentliche Hash-Loop laeuft in libminer.so (SHA-NI). Python steuert nur.
# Faellt automatisch auf reines Python zurueck, falls die Library fehlt.
LIB = None
LIB_HAS_NI = False
LIB_HAS_NEON = False
def _load_lib():
    global LIB, LIB_HAS_NI, LIB_HAS_NEON
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("libminer.so", os.path.join(here, "libminer.so"), "/app/libminer.so"):
        try:
            lib = ctypes.CDLL(name)
        except OSError:
            continue
        lib.miner_init.restype = ctypes.c_int
        lib.miner_selftest.restype = ctypes.c_int
        lib.miner_have_ni.restype = ctypes.c_int
        lib.miner_midstate.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint32)]
        lib.miner_search.argtypes = [
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_int), ctypes.c_char_p]
        lib.miner_search.restype = ctypes.c_int
        try:
            ni = lib.miner_init()
            if not lib.miner_selftest():
                continue
        except Exception:
            continue
        # miner_have_neon gibt es erst ab der ARM-NEON-Version — aeltere .so
        # ohne das Symbol duerfen nicht scheitern.
        neon = 0
        try:
            lib.miner_have_neon.restype = ctypes.c_int
            neon = lib.miner_have_neon()
        except AttributeError:
            pass
        LIB = lib
        LIB_HAS_NI = bool(ni)
        LIB_HAS_NEON = bool(neon)
        return
_load_lib()

DATA_DIR    = os.environ.get("DATA_DIR", "/data")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")

# ------------------------------- Konfiguration -----------------------------
def default_config():
    return {
        "pool_url":    os.environ.get("POOL_URL", "solo.ckpool.org"),
        "pool_port":   int(os.environ.get("POOL_PORT", "3333")),
        "btc_address": os.environ.get("BTC_ADDRESS", "").strip(),
        "worker_name": os.environ.get("WORKER_NAME", "umbrel").strip(),
        # Ohne Vorgabe einen Kern fuer Dashboard/OS frei lassen — gerade auf
        # schwacher Hardware (Raspi) laeuft die Web-UI sonst zaeh.
        "threads":     int(os.environ.get("THREADS") or max(1, (os.cpu_count() or 1) - 1)),
        "suggest_diff": float(os.environ.get("SUGGEST_DIFF", "1000") or 0),
        "mining_on":   True,
    }

def load_config():
    cfg = default_config()
    try:
        with open(CONFIG_PATH) as f:
            saved = json.load(f)
        cfg.update({k: saved[k] for k in cfg if k in saved})
    except Exception:
        pass
    # Konvertierungen mit absichern: eine von Hand kaputteditierte config.json
    # (z. B. "threads": "abc") darf die App beim Start nicht in eine
    # Restart-Schleife schicken — dann lieber auf die Defaults zurueckfallen.
    d = default_config()
    try: cfg["threads"] = max(1, min(256, int(cfg["threads"])))
    except (TypeError, ValueError): cfg["threads"] = d["threads"]
    try: cfg["pool_port"] = int(cfg["pool_port"])
    except (TypeError, ValueError): cfg["pool_port"] = d["pool_port"]
    try: cfg["suggest_diff"] = max(0.0, float(cfg["suggest_diff"]))
    except (TypeError, ValueError): cfg["suggest_diff"] = d["suggest_diff"]
    return cfg

def save_config(cfg):
    # Atomar schreiben: erst in eine Temp-Datei, dann per os.replace() an ihren
    # Platz. So bleibt bei Stromausfall mitten im Schreiben nie eine halbe
    # config.json zurueck — entweder die alte oder die neue, nie ein Fragment.
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = CONFIG_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cfg, f, indent=2)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, CONFIG_PATH)
    except Exception as e:
        log(f"Konnte Config nicht speichern: {e}")

# ------------------------------- Laufzeit-Zustand --------------------------
STATE = {
    "connected": False, "difficulty": 0.0, "job_id": None,
    "hashrate": 0.0, "active_threads": 0,
    "shares_accepted": 0, "shares_rejected": 0, "shares_found": 0,
    "best_share_zeros": 0, "best_share_diff": 0.0, "last_share_time": None,
    "started": time.time(), "log": [], "_thr": {},
}
STATE_LOCK = threading.Lock()

def log(msg):
    line = f"{time.strftime('%H:%M:%S')}  {msg}"
    print(line, flush=True)
    with STATE_LOCK:
        STATE["log"].append(line); STATE["log"] = STATE["log"][-40:]

CONFIG = load_config()
CONFIG_LOCK = threading.Lock()

# ------------------------------- SHA-256d ----------------------------------
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def swap32(b):  return b"".join(b[i:i+4][::-1] for i in range(0, len(b), 4))

# ------------------------------- Job -> Header ------------------------------
def build_coinbase_and_merkle(job, extranonce1, extranonce2):
    coinbase = (binascii.unhexlify(job["coinb1"]) + extranonce1 + extranonce2
                + binascii.unhexlify(job["coinb2"]))
    root = sha256d(coinbase)
    for branch in job["merkle_branch"]:
        root = sha256d(root + binascii.unhexlify(branch))
    return root

def build_header(job, merkle_root, ntime, nonce):
    return (struct.pack("<I", int(job["version"], 16))
            + swap32(binascii.unhexlify(job["prevhash"]))
            + merkle_root
            + struct.pack("<I", ntime)
            + struct.pack("<I", int(job["nbits"], 16))
            + struct.pack("<I", nonce))

# bdiff-1-Target (ckpool/Bitcoin): Share-Difficulty = DIFF1 / Hashwert.
DIFF1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000

def target_from_difficulty(diff):
    if diff <= 0: diff = 1e-9
    return int(DIFF1 / diff)

def share_diff_from_hash(hash_be):
    # hash_be = 32-Byte big-endian SHA-Ausgabe (wie von der C-Lib). Als Zahl
    # gilt sie little-endian (Index 31 = hoechstwertiges Byte), passend zum
    # Target-Vergleich. Exakte Share-Difficulty = DIFF1 / Hashwert.
    val = int.from_bytes(hash_be, "little")
    return (DIFF1 / val) if val else 0.0

def leading_zero_bits(n):
    return 256 if n == 0 else 256 - n.bit_length()

# ------------------------------- Stratum-Client ----------------------------
class Stratum:
    def __init__(self, host, port):
        self.host, self.port = host, port
        self.sock = None; self.buf = b""; self.msg_id = 1
        self.extranonce1 = b""; self.extranonce2_size = 4
        self.job = None; self.difficulty = 1.0
        self.lock = threading.Lock()
        self.send_lock = threading.Lock()  # send() kommt aus mehreren Threads
        self.pending = {}   # msg_id -> method, um Server-Antworten zuzuordnen
        self.wanted_diff = 0.0  # wird erst NACH erfolgreicher Autorisierung gesendet

    def connect(self):
        log(f"Verbinde mit {self.host}:{self.port} ...")
        self.sock = socket.create_connection((self.host, self.port), timeout=30)
        # Der 30-s-Wert oben gilt nur fuers Verbinden. Fuer den laufenden Empfang
        # einen grosszuegigen Timeout setzen: ckpool schickt oft nur ~alle 30 s
        # etwas, ein zu knapper recv-Timeout wuerde staendig unnoetige Reconnects
        # ausloesen. Erst nach langer echter Stille gilt die Verbindung als tot.
        self.sock.settimeout(180)
        with STATE_LOCK: STATE["connected"] = True
        log("TCP-Verbindung steht.")

    def close(self):
        try:
            if self.sock: self.sock.close()
        except Exception: pass
        self.pending.clear()
        with STATE_LOCK: STATE["connected"] = False

    def send(self, method, params):
        # Alle Worker-Threads submitten ueber denselben Socket — ohne Lock
        # koennten sich msg_ids doppeln und sendall-Schreibvorgaenge verschraenken.
        with self.send_lock:
            mid = self.msg_id
            self.msg_id += 1
            self.pending[mid] = method
            obj = {"id": mid, "method": method, "params": params}
            self.sock.sendall((json.dumps(obj) + "\n").encode())

    def recv_lines(self):
        while b"\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk: raise ConnectionError("Pool hat Verbindung geschlossen")
            self.buf += chunk
        lines = self.buf.split(b"\n"); self.buf = lines[-1]
        for ln in lines[:-1]:
            ln = ln.strip()
            if ln: yield json.loads(ln.decode())

    def subscribe_authorize(self, btc_address, worker):
        self.send("mining.subscribe", ["ckpool-miner/2.0"])
        user = f"{btc_address}.{worker}" if btc_address else worker
        self.send("mining.authorize", [user, "x"])
        log(f"subscribe + authorize (User: {user})")

    def suggest_difficulty(self, diff):
        # Dem Pool eine gewuenschte (niedrigere) Share-Difficulty vorschlagen,
        # damit CPU/Raspi ueberhaupt Shares einreichen. Der Pool darf den Wert
        # auf sein erlaubtes Minimum anheben — dann wirkt es nur teilweise.
        #
        # WICHTIG: Erst nach erfolgreicher Autorisierung aufrufen (siehe
        # handle()). ckpool autorisiert asynchron und verwirft ein
        # suggest_difficulty von noch nicht autorisierten Clients kommentarlos —
        # zu frueh gesendet ging der Wunsch je nach Timing mal durch, mal nicht.
        if diff and diff > 0:
            self.send("mining.suggest_difficulty", [diff])
            log(f"Wunsch-Difficulty an Pool gesendet: {diff:g}")

    def handle(self, msg):
        if msg.get("method") == "mining.notify":
            self._on_notify(msg["params"])
        elif msg.get("method") == "mining.set_difficulty":
            self.difficulty = float(msg["params"][0])
            with STATE_LOCK: STATE["difficulty"] = self.difficulty
            log(f"Neue Difficulty: {self.difficulty}")
        elif "result" in msg:
            # Antwort auf eine unserer Anfragen — anhand der id der Methode
            # zuordnen. Nur echte mining.submit-Antworten sind Shares (frueher
            # wurde jede "result: true"-Antwort, auch die von mining.authorize,
            # faelschlich als akzeptierter Share gezaehlt).
            method = self.pending.pop(msg.get("id"), None)
            r = msg["result"]
            if method == "mining.subscribe":
                if isinstance(r, list) and len(r) >= 3 and isinstance(r[1], str):
                    try:
                        self.extranonce1 = binascii.unhexlify(r[1])
                        self.extranonce2_size = int(r[2])
                        log(f"extranonce1={r[1]} size={self.extranonce2_size}")
                    except Exception: pass
            elif method == "mining.authorize":
                if r is True:
                    log("Autorisierung erfolgreich.")
                    self.suggest_difficulty(self.wanted_diff)
                else:
                    log(f"AUTORISIERUNG ABGELEHNT (Adresse gueltig?): {msg.get('error')}")
            elif method == "mining.submit":
                if r is True:
                    with STATE_LOCK: STATE["shares_accepted"] += 1
                    log("Share AKZEPTIERT!")
                else:
                    with STATE_LOCK: STATE["shares_rejected"] += 1
                    log(f"Share abgelehnt: {msg.get('error')}")

    def _on_notify(self, p):
        job = {"job_id":p[0],"prevhash":p[1],"coinb1":p[2],"coinb2":p[3],
               "merkle_branch":p[4],"version":p[5],"nbits":p[6],"ntime":p[7],"clean":p[8]}
        with self.lock: self.job = job
        with STATE_LOCK: STATE["job_id"] = job["job_id"]
        log(f"Neuer Job {job['job_id']} (clean={job['clean']})")

    def submit(self, user, job_id, en2_hex, ntime_hex, nonce_hex):
        self.send("mining.submit", [user, job_id, en2_hex, ntime_hex, nonce_hex])

# ------------------------------- Mining-Worker ------------------------------
def mine_worker(strat, worker_id, get_nthreads, get_user, stop_evt):
    last_report = time.time(); batch = 0
    # Zaehler fuer erschoepfte Nonce-Raeume: fliesst in die Extranonce2 ein,
    # damit nach einem kompletten 32-Bit-Durchlauf NEUE Header entstehen statt
    # denselben Raum bis zum naechsten Job identisch nochmal zu hashen.
    en2_round = 0
    while not stop_evt.is_set():
        with strat.lock:
            job = strat.job; en1 = strat.extranonce1
            en2_size = strat.extranonce2_size; diff = strat.difficulty
        if not job:
            time.sleep(0.2); continue
        nthreads = get_nthreads()
        # worker_id in den unteren Bits, Runden-Zaehler darueber (Threads sind
        # auf 256 begrenzt) — auf die vom Pool erlaubte Breite maskiert.
        en2_val = (worker_id + 256 * en2_round) & ((1 << (8 * en2_size)) - 1)
        extranonce2 = en2_val.to_bytes(en2_size, "little")
        merkle_root = build_coinbase_and_merkle(job, en1, extranonce2)
        ntime = int(job["ntime"], 16)
        share_target = target_from_difficulty(diff)
        # Fuer die C-Lib: Target im selben Byte-Layout, in dem le_leq() die
        # SHA-Ausgabe als little-endian Zahl liest (Index 31 = hoechstwertiges
        # Byte) — also little-endian. Mit "big" (frueherer Bug) verglich die
        # C-Lib gegen ein byteverdrehtes Target und fand praktisch nie Shares.
        target_le = share_target.to_bytes(32, "little")
        cur_job = job["job_id"]; step = max(1, nthreads)

        if LIB is not None:
            # --- Schneller Pfad: C-Library rechnet den Nonce-Durchlauf ---
            # Der 80-Byte-Header ist version(4)+prev(32)+merkle(32)+time(4)+bits(4)+nonce(4).
            # Erste 64 Byte = version+prev+merkle[0:28].  Tail(16) = merkle[28:32]+time+bits+nonce.
            full_wo_nonce = (struct.pack("<I", int(job["version"], 16))
                             + swap32(binascii.unhexlify(job["prevhash"]))
                             + merkle_root
                             + struct.pack("<I", ntime)
                             + struct.pack("<I", int(job["nbits"], 16)))
            hdr64 = full_wo_nonce[:64]
            tail16 = full_wo_nonce[64:76] + b"\x00\x00\x00\x00"  # Nonce-Platzhalter
            mid = (ctypes.c_uint32 * 8)()
            LIB.miner_midstate(hdr64, mid)
            found = ctypes.c_uint32(0); hd = ctypes.c_uint64(0)
            bz = ctypes.c_int(0)
            best_hash = ctypes.create_string_buffer(32)  # kleinster Hash je Aufruf
            nonce = worker_id
            # Hashes pro C-Aufruf. Adaptiv nachgeregelt, sodass ein Aufruf ~0,3 s
            # dauert: schnelle Backends (SHA-NI) wuerden bei festem CHUNK zu oft
            # nach Python zuruecklaufen (Overhead), langsame (Raspi-Skalar)
            # reagierten zu traege auf Job-Wechsel. Grenzen halten es gutmuetig.
            CHUNK = 200000
            CHUNK_MIN, CHUNK_MAX, TARGET_DT = 50000, 8000000, 0.3
            while not stop_evt.is_set():
                with strat.lock:
                    if strat.job is None or strat.job["job_id"] != cur_job: break
                t0 = time.time()
                cur_chunk = CHUNK
                hit = LIB.miner_search(mid, tail16, target_le,
                                       nonce, step, cur_chunk,
                                       ctypes.byref(found), ctypes.byref(hd),
                                       ctypes.byref(bz), best_hash)
                dt = time.time() - t0
                done = hd.value
                sdiff = share_diff_from_hash(best_hash.raw)  # exakte Difficulty
                # CHUNK sanft Richtung Zieldauer ziehen (gleitender Mittelwert).
                if dt > 0.001:
                    ideal = cur_chunk * (TARGET_DT / dt)
                    CHUNK = int(max(CHUNK_MIN, min(CHUNK_MAX, 0.5 * cur_chunk + 0.5 * ideal)))
                with STATE_LOCK:
                    if bz.value > STATE["best_share_zeros"]:
                        STATE["best_share_zeros"] = bz.value
                    if sdiff > STATE["best_share_diff"]:
                        STATE["best_share_diff"] = sdiff
                    STATE["_thr"][worker_id] = done / max(1e-6, dt)
                    STATE["hashrate"] = sum(STATE["_thr"].values())
                last_report = time.time()
                if hit:
                    w = found.value
                    with STATE_LOCK:
                        STATE["shares_found"] += 1; STATE["last_share_time"] = time.time()
                    log(f"T{worker_id}: SHARE (nonce={w:08x}, {bz.value} Nullbits)")
                    try:
                        strat.submit(get_user(), cur_job,
                                     binascii.hexlify(extranonce2).decode(),
                                     f"{ntime:08x}", f"{w:08x}")
                    except Exception as e:
                        log(f"Submit-Fehler: {e}")
                    nonce = w + step   # hinter dem Treffer weitersuchen
                else:
                    nonce += step * cur_chunk
                if nonce > 0xffffffff:
                    en2_round += 1; break
        else:
            # --- Fallback: reines Python (langsam, aber funktioniert ueberall) ---
            nonce = worker_id
            while not stop_evt.is_set():
                with strat.lock:
                    if strat.job is None or strat.job["job_id"] != cur_job: break
                h = sha256d(build_header(job, merkle_root, ntime, nonce))
                hi = int.from_bytes(h, "little"); batch += 1
                zb = leading_zero_bits(hi)
                sdiff = (DIFF1 / hi) if hi else 0.0   # exakte Share-Difficulty
                with STATE_LOCK:
                    if zb > STATE["best_share_zeros"]: STATE["best_share_zeros"] = zb
                    if sdiff > STATE["best_share_diff"]: STATE["best_share_diff"] = sdiff
                if hi <= share_target:
                    with STATE_LOCK:
                        STATE["shares_found"] += 1; STATE["last_share_time"] = time.time()
                    log(f"T{worker_id}: SHARE (nonce={nonce:08x}, {zb} Nullbits)")
                    try:
                        strat.submit(get_user(), cur_job,
                                     binascii.hexlify(extranonce2).decode(),
                                     f"{ntime:08x}", f"{nonce:08x}")
                    except Exception as e:
                        log(f"Submit-Fehler: {e}")
                nonce += step
                if nonce > 0xffffffff:
                    en2_round += 1; break
                if batch >= 20000:
                    now = time.time(); dt = now - last_report
                    if dt > 0:
                        with STATE_LOCK:
                            STATE["_thr"][worker_id] = batch / dt
                            STATE["hashrate"] = sum(STATE["_thr"].values())
                    last_report = now; batch = 0
    with STATE_LOCK:
        STATE["_thr"].pop(worker_id, None)
        STATE["hashrate"] = sum(STATE["_thr"].values())

# ------------------------------- Orchestrierung ----------------------------
class Controller(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.strat = None
        self.workers = {}
        self.applied = None
        self._stopall = threading.Event()

    def _conn_key(self, cfg):
        return (cfg["pool_url"], cfg["pool_port"], cfg["btc_address"],
                cfg["worker_name"], cfg.get("suggest_diff", 0))

    def current_user(self):
        with CONFIG_LOCK:
            a, w = CONFIG["btc_address"], CONFIG["worker_name"]
        return f"{a}.{w}" if a else w

    def current_threads(self):
        with CONFIG_LOCK:
            return CONFIG["threads"] if CONFIG["mining_on"] else 0

    def _stop_all_workers(self):
        for wid,(t,ev) in list(self.workers.items()): ev.set()
        for wid,(t,ev) in list(self.workers.items()): t.join(timeout=2)
        self.workers.clear()
        with STATE_LOCK:
            STATE["_thr"].clear(); STATE["hashrate"]=0.0; STATE["active_threads"]=0

    def _sync_workers(self, want):
        for wid in sorted(self.workers, reverse=True):
            if len(self.workers) <= want: break
            t,ev = self.workers.pop(wid); ev.set(); t.join(timeout=2)
        nxt = 0
        while len(self.workers) < want:
            while nxt in self.workers: nxt += 1
            ev = threading.Event()
            t = threading.Thread(target=mine_worker,
                    args=(self.strat, nxt, self.current_threads, self.current_user, ev),
                    daemon=True)
            t.start(); self.workers[nxt] = (t, ev)
        with STATE_LOCK:
            STATE["active_threads"] = len(self.workers)

    def run(self):
        while not self._stopall.is_set():
            with CONFIG_LOCK: cfg = dict(CONFIG)
            if not cfg["mining_on"]:
                if self.workers: self._stop_all_workers()
                if self.strat:
                    old, self.strat = self.strat, None
                    old.close(); self.applied=None
                time.sleep(0.5); continue
            if self.strat is None or self.applied != self._conn_key(cfg):
                if self.workers: self._stop_all_workers()
                # Erst abhaengen, dann schliessen: so erkennt der alte rx-Thread
                # sich sicher als veraltet und pfuscht nicht in den neuen Zustand.
                old, self.strat = self.strat, None
                if old: old.close()
                try:
                    self.strat = Stratum(cfg["pool_url"], cfg["pool_port"])
                    # Wunsch-Difficulty merken — gesendet wird sie erst, wenn die
                    # authorize-Antwort da ist (sonst ignoriert ckpool sie).
                    self.strat.wanted_diff = cfg.get("suggest_diff", 0)
                    self.strat.connect()
                    self.strat.subscribe_authorize(cfg["btc_address"], cfg["worker_name"])
                    self.applied = self._conn_key(cfg)
                    threading.Thread(target=self._rx_loop, args=(self.strat,), daemon=True).start()
                except Exception as e:
                    log(f"Verbindungsfehler: {e}. Neuer Versuch in 10 s.")
                    self.strat=None; time.sleep(10); continue
            self._sync_workers(cfg["threads"])
            time.sleep(1)

    def _rx_loop(self, strat):
        try:
            while strat is self.strat and not self._stopall.is_set():
                for msg in strat.recv_lines():
                    # Eine einzelne unerwartete/kaputte Pool-Nachricht darf nicht
                    # die ganze Verbindung killen (sonst unnoetiger Reconnect).
                    try:
                        strat.handle(msg)
                    except Exception as e:
                        log(f"Nachricht ignoriert ({e}): {str(msg)[:120]}")
        except Exception as e:
            # Nur reagieren, wenn das noch die AKTUELLE Verbindung ist. Beim
            # Verbindungswechsel stirbt der alte rx-Thread erst, nachdem die
            # neue Verbindung schon steht — der wuerde sonst faelschlich
            # "getrennt" anzeigen, obwohl die neue Verbindung Jobs liefert.
            if strat is self.strat:
                log(f"Empfang beendet: {e}")
                with STATE_LOCK: STATE["connected"]=False
                self.applied=None

CONTROLLER = Controller()

# ------------------------------- Web-Dashboard ------------------------------
# Statisches Grundgeruest. Die Live-Werte (Karten, Log, Status) traegt der
# Browser nach — per Server-Sent-Events (SSE) statt die ganze Seite neu zu
# laden. Das spart auf schwacher Hardware (Raspi) Rechenzeit und macht das
# Flackern und den Fokus-Workaround von frueher ueberfluessig. Nur die
# Formularfelder werden einmalig serverseitig vorbelegt (@TOKEN@), damit
# laufende Eingaben nicht von Updates ueberschrieben werden.
PAGE = """<!doctype html><html lang=de><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>ckpool Solo-Miner</title>
<style>
 body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;margin:0;padding:24px}
 h1{font-size:20px;margin:0 0 4px} .sub{color:#8a8f98;font-size:13px;margin-bottom:16px}
 .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}
 .card{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:14px}
 .k{color:#8a8f98;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
 .v{font-size:22px;font-weight:600;margin-top:6px}
 .ok{color:#4ade80} .no{color:#f87171}
 form{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:16px;margin-bottom:18px}
 label{display:block;font-size:12px;color:#8a8f98;margin:10px 0 4px}
 input{background:#0f1115;border:1px solid #2b313c;color:#e6e6e6;border-radius:7px;
        padding:8px 10px;font-size:14px;width:100%;box-sizing:border-box}
 .row{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
 button{margin-top:14px;background:#2563eb;color:#fff;border:0;border-radius:8px;
         padding:10px 16px;font-size:14px;font-weight:600;cursor:pointer}
 button.stop{background:#b91c1c}
 .warn{background:#2a1f10;border:1px solid #4a3410;color:#f5c26b;border-radius:10px;
        padding:12px;font-size:13px;margin-bottom:18px}
 .log{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:14px;
       font-family:ui-monospace,monospace;font-size:12px;line-height:1.6;
       max-height:280px;overflow:auto;white-space:pre-wrap}
 .flex{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
 #live{color:#8a8f98;font-size:12px;margin-left:auto}
</style></head><body>
<h1>SHA-256d Solo-Miner</h1>
<div class=sub><span id=minestate></span> &nbsp;|&nbsp; Pool: <span id=pool></span> &nbsp;|&nbsp; <span id=addr></span></div>
<div class=warn>Lernprojekt: Auf echter Bitcoin-Difficulty ist ein Blockfund mit CPU praktisch ausgeschlossen.</div>

<div class=grid>
 <div class=card><div class=k>Verbindung</div><div id=conn class="v">-</div></div>
 <div class=card><div class=k>Backend</div><div id=backend class=v style="font-size:16px">-</div></div>
 <div class=card><div class=k>Hashrate</div><div id=hr class=v>-</div></div>
 <div class=card><div class=k>Aktive Threads</div><div id=athreads class=v>-</div></div>
 <div class=card><div class=k>Difficulty</div><div id=diff class=v>-</div></div>
 <div class=card><div class=k>Shares akz.</div><div id=acc class=v>-</div></div>
 <div class=card><div class=k>Shares abg.</div><div id=rej class=v>-</div></div>
 <div class=card><div class=k>Beste Nullbits</div><div id=best class=v>-</div></div>
 <div class=card><div class=k>CPU-Temp</div><div id=temp class=v>-</div></div>
 <div class=card><div class=k>Laufzeit</div><div id=up class=v>-</div></div>
</div>

<form onsubmit="return save(event)">
 <div class=flex>
   <button type=button id=togbtn onclick="toggle()">-</button>
   <span style="color:#8a8f98;font-size:13px">Mining <span id=onoff></span></span>
   <span id=live>&#9679; live</span>
 </div>
 <div class=row>
   <div><label>Threads (1-@MAXTHREADS@)</label>
     <input id=threads type=number min=1 max=@MAXTHREADS@ value="@THREADS@"></div>
   <div><label>Worker-Name</label>
     <input id=worker value="@WORKER@"></div>
 </div>
 <label>BTC-Adresse (Stratum-Benutzer)</label>
 <input id=btc value="@BTC@">
 <div class=row>
   <div><label>Pool-Host</label><input id=poolurl value="@POOLURL@"></div>
   <div><label>Pool-Port</label><input id=poolport type=number value="@POOLPORT@"></div>
 </div>
 <label>Wunsch-Difficulty (0 = Pool entscheiden lassen; Pool kann nach oben begrenzen)</label>
 <input id=suggestdiff type=number min=0 step=any value="@SUGGESTDIFF@">
 <button type=submit>Einstellungen speichern &amp; anwenden</button>
 <span id=msg style="margin-left:12px;color:#4ade80;font-size:13px"></span>
</form>

<div id=log class=log>(verbinde ...)</div>

<script>
function set(id,v){var el=document.getElementById(id); if(el&&el.textContent!==v)el.textContent=v;}
function apply(d){
  set('minestate',d.minestate); set('pool',d.pool); set('addr',d.addr);
  set('conn',d.conn); var c=document.getElementById('conn'); if(c)c.className='v '+(d.connected?'ok':'no');
  set('backend',d.backend); set('hr',d.hr); set('athreads',d.athreads);
  set('diff',d.diff); set('acc',d.acc); set('rej',d.rej); set('best',d.best); set('temp',d.temp); set('up',d.up);
  set('onoff',d.onoff);
  var b=document.getElementById('togbtn'); if(b){b.textContent=d.mining_on?'Stoppen':'Starten'; b.className=d.mining_on?'stop':'';}
  set('log',d.log);
}
async function save(e){
  e.preventDefault();
  const body={
    threads:parseInt(document.getElementById('threads').value),
    worker_name:document.getElementById('worker').value,
    btc_address:document.getElementById('btc').value,
    pool_url:document.getElementById('poolurl').value,
    pool_port:parseInt(document.getElementById('poolport').value),
    suggest_diff:parseFloat(document.getElementById('suggestdiff').value)
  };
  const r=await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  document.getElementById('msg').textContent = r.ok ? 'Gespeichert.' : 'Fehler.';
  setTimeout(()=>{document.getElementById('msg').textContent='';},2000);
  return false;
}
async function toggle(){ await fetch('/api/toggle',{method:'POST'}); }
// Bevorzugt SSE (kein Neuladen). Faellt automatisch auf Polling zurueck, falls
// der EventSource-Stream nicht durchkommt (z. B. wenn ein Proxy ihn puffert).
var live=document.getElementById('live');
function startPoll(){
  live.textContent='auto-refresh';
  setInterval(async()=>{try{const r=await fetch('/api/view');apply(await r.json());}catch(_){}} ,3000);
}
if(window.EventSource){
  var es=new EventSource('/api/events'), ok=false;
  es.onmessage=function(e){ok=true;try{apply(JSON.parse(e.data));}catch(_){}} ;
  es.onerror=function(){if(!ok){es.close();startPoll();}};
}else{ startPoll(); }
</script>
</body></html>"""

def fmt_hr(hs):
    for u in ["H/s","kH/s","MH/s","GH/s"]:
        if hs < 1000: return f"{hs:.1f} {u}"
        hs/=1000
    return f"{hs:.1f} TH/s"

# CPU-Temperatur (v. a. fuer Raspi interessant): Dauerlast auf allen Kernen
# drosselt einen ungekuehlten Pi ab ~80 C. Die Standard-Thermal-Zone reicht als
# grobe Anzeige; ist keine vorhanden (viele x86-Container), wird nichts gezeigt.
_TEMP_PATHS = ("/sys/class/thermal/thermal_zone0/temp",)
def read_cpu_temp():
    for p in _TEMP_PATHS:
        try:
            with open(p) as f:
                milli = int(f.read().strip())
            return milli / 1000.0 if milli > 1000 else float(milli)
        except Exception:
            continue
    return None

def fmt_diff(d):
    if d <= 0: return "-"
    if d < 1: return f"{d:.3g}"          # Bruchteile (z. B. 0.125) sauf ~3 Stellen
    for u in ["", "k", "M", "G", "T", "P"]:
        if d < 1000: return (f"{d:.2f}" if not u else f"{d:.1f}{u}")
        d /= 1000
    return f"{d:.1f}E"

def state_view():
    with STATE_LOCK: s = {k: v for k, v in STATE.items() if k != "_thr"}
    with CONFIG_LOCK: c = dict(CONFIG)
    up = int(time.time() - s["started"])
    z = s["best_share_zeros"]; bd = s.get("best_share_diff", 0.0)
    return {
        "minestate": "Mining laeuft" if c["mining_on"] else "Mining pausiert",
        "mining_on": bool(c["mining_on"]),
        "onoff": "ein" if c["mining_on"] else "aus",
        "pool": f'{c["pool_url"]}:{c["pool_port"]}',
        "addr": (c["btc_address"] or "(keine Adresse)") + "." + c["worker_name"],
        "connected": bool(s["connected"]),
        "conn": "verbunden" if s["connected"] else "getrennt",
        "backend": s.get("backend", "?"),
        "hr": fmt_hr(s["hashrate"]),
        "athreads": s["active_threads"],
        "diff": f'{s["difficulty"]:.0f}' if s["difficulty"] else "-",
        "acc": s["shares_accepted"], "rej": s["shares_rejected"],
        "best": (f"{z} (Diff {fmt_diff(bd)})" if z else "0"),
        "up": f"{up//3600}h {up%3600//60}m {up%60}s",
        "temp": (f"{t:.0f} °C" if (t := read_cpu_temp()) is not None else "—"),
        "log": "\n".join(reversed(s["log"])) or "(warte auf Ereignisse)",
    }

def render_page():
    with CONFIG_LOCK: c = dict(CONFIG)
    tokens = {
        "@MAXTHREADS@": str(os.cpu_count() or 1),
        "@THREADS@":    str(c["threads"]),
        "@WORKER@":     html.escape(str(c["worker_name"]), quote=True),
        "@BTC@":        html.escape(str(c["btc_address"]), quote=True),
        "@POOLURL@":    html.escape(str(c["pool_url"]), quote=True),
        "@POOLPORT@":   str(c["pool_port"]),
        "@SUGGESTDIFF@": ("%g" % c.get("suggest_diff", 0)),
    }
    page = PAGE
    for k, v in tokens.items():
        page = page.replace(k, v)
    return page

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def handle(self):
        # Bricht ein Client (Browser, SSE-Reconnect) die Verbindung ab, wirft der
        # Basis-Handler beim Lesen der naechsten Request-Zeile einen
        # ConnectionResetError/BrokenPipe — ohne Behandlung spuckt socketserver
        # dafuer einen Traceback ins Log. Das ist voellig harmlos: einfach
        # schlucken, damit das Log sauber bleibt.
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
            pass
    def _json(self,code,obj):
        b=json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        if self.path=="/api/config":
            ln=int(self.headers.get("Content-Length","0"))
            try:
                data=json.loads(self.rfile.read(ln).decode())
            except Exception:
                return self._json(400,{"error":"bad json"})
            # Erst ALLE Werte validieren, dann anwenden — ein ungueltiges Feld
            # (z. B. leerer Port -> null) darf keine halbe Config hinterlassen
            # und keinen unbehandelten Traceback im Handler ausloesen.
            upd = {}
            try:
                if "threads" in data:     upd["threads"]=max(1,min(256,int(data["threads"])))
                if "worker_name" in data: upd["worker_name"]=str(data["worker_name"]).strip()
                if "btc_address" in data: upd["btc_address"]=str(data["btc_address"]).strip()
                if "pool_url" in data:    upd["pool_url"]=str(data["pool_url"]).strip()
                if "pool_port" in data:   upd["pool_port"]=int(data["pool_port"])
                if "suggest_diff" in data: upd["suggest_diff"]=max(0.0,float(data["suggest_diff"]))
            except (TypeError, ValueError):
                return self._json(400,{"error":"ungueltiger Wert"})
            with CONFIG_LOCK:
                CONFIG.update(upd)
                save_config(CONFIG)
            log("Einstellungen aktualisiert (via Dashboard).")
            return self._json(200,{"ok":True})
        if self.path=="/api/toggle":
            with CONFIG_LOCK:
                CONFIG["mining_on"]=not CONFIG["mining_on"]; save_config(CONFIG)
                s=CONFIG["mining_on"]
            log(f"Mining {'gestartet' if s else 'gestoppt'} (via Dashboard).")
            return self._json(200,{"mining_on":s})
        self._json(404,{"error":"not found"})

    def do_GET(self):
        # Rohzustand (Kompatibilitaet); fuer die UI ist /api/view die Quelle.
        if self.path=="/api/state":
            with STATE_LOCK: s={k:v for k,v in STATE.items() if k!="_thr"}
            with CONFIG_LOCK: s["config"]=dict(CONFIG)
            return self._json(200,s)
        # Fertig formatierte Anzeige-Werte — von SSE und Polling-Fallback genutzt.
        if self.path=="/api/view":
            return self._json(200, state_view())
        # Server-Sent-Events: haelt die Verbindung offen und schiebt alle 2 s den
        # aktuellen Zustand. ThreadingHTTPServer gibt jedem Client einen eigenen
        # (Daemon-)Thread, ein blockierender Loop hier ist also unkritisch.
        if self.path=="/api/events":
            self.send_response(200)
            self.send_header("Content-Type","text/event-stream")
            self.send_header("Cache-Control","no-cache")
            self.send_header("Connection","keep-alive")
            self.send_header("X-Accel-Buffering","no")  # Proxy nicht puffern lassen
            self.end_headers()
            try:
                while True:
                    payload=json.dumps(state_view())
                    self.wfile.write(f"data: {payload}\n\n".encode())
                    self.wfile.flush()
                    time.sleep(2)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            return
        page=render_page().encode()
        self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length",str(len(page))); self.end_headers(); self.wfile.write(page)

def main():
    port=int(os.environ.get("WEB_PORT","8080"))
    if LIB is not None:
        kind = "SHA-NI" if LIB_HAS_NI else "NEON x4" if LIB_HAS_NEON else "Scalar"
        log(f"Hash-Backend: C-Library ({kind}) — schnell.")
    else:
        log("Hash-Backend: reines Python (Fallback) — libminer.so nicht gefunden.")
    with STATE_LOCK:
        STATE["backend"] = ("C/SHA-NI" if (LIB and LIB_HAS_NI)
                            else "C/NEON x4" if (LIB and LIB_HAS_NEON)
                            else "C/Scalar" if LIB else "Python")
    with CONFIG_LOCK:
        if not CONFIG["btc_address"]:
            log("WARNUNG: keine BTC-Adresse gesetzt (im Dashboard eintragbar).")
        log(f"Start: {CONFIG['threads']} Threads, Pool {CONFIG['pool_url']}:{CONFIG['pool_port']}")
    CONTROLLER.start()
    log(f"Dashboard auf Port {port} bereit.")
    ThreadingHTTPServer(("0.0.0.0",port),Handler).serve_forever()

if __name__=="__main__":
    main()
