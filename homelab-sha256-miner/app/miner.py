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

import os, sys, json, socket, time, struct, hashlib, threading, binascii, ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ------------------------------- C-Library (Hotpath) -----------------------
# Der eigentliche Hash-Loop laeuft in libminer.so (SHA-NI). Python steuert nur.
# Faellt automatisch auf reines Python zurueck, falls die Library fehlt.
LIB = None
LIB_HAS_NI = False
def _load_lib():
    global LIB, LIB_HAS_NI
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
            ctypes.POINTER(ctypes.c_int)]
        lib.miner_search.restype = ctypes.c_int
        try:
            ni = lib.miner_init()
            if not lib.miner_selftest():
                continue
        except Exception:
            continue
        LIB = lib
        LIB_HAS_NI = bool(ni)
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
        "threads":     int(os.environ.get("THREADS") or (os.cpu_count() or 1)),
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
    cfg["threads"]   = max(1, min(256, int(cfg["threads"])))
    cfg["pool_port"] = int(cfg["pool_port"])
    try: cfg["suggest_diff"] = max(0.0, float(cfg["suggest_diff"]))
    except Exception: cfg["suggest_diff"] = 0.0
    return cfg

def save_config(cfg):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(CONFIG_PATH, "w") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        log(f"Konnte Config nicht speichern: {e}")

# ------------------------------- Laufzeit-Zustand --------------------------
STATE = {
    "connected": False, "difficulty": 0.0, "job_id": None,
    "hashrate": 0.0, "active_threads": 0,
    "shares_accepted": 0, "shares_rejected": 0, "shares_found": 0,
    "best_share_zeros": 0, "last_share_time": None,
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

def target_from_difficulty(diff):
    diff1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
    if diff <= 0: diff = 1e-9
    return int(diff1 / diff)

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
        target_be = share_target.to_bytes(32, "big")  # fuer C-Lib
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
            nonce = worker_id
            CHUNK = 200000   # Hashes pro C-Aufruf, dann zurueck zu Python
            while not stop_evt.is_set():
                with strat.lock:
                    if strat.job is None or strat.job["job_id"] != cur_job: break
                hit = LIB.miner_search(mid, tail16, target_be,
                                       nonce, step, CHUNK,
                                       ctypes.byref(found), ctypes.byref(hd),
                                       ctypes.byref(bz))
                done = hd.value
                with STATE_LOCK:
                    if bz.value > STATE["best_share_zeros"]:
                        STATE["best_share_zeros"] = bz.value
                    STATE["_thr"][worker_id] = done / max(1e-6, (time.time()-last_report))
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
                    nonce += step * CHUNK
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
                with STATE_LOCK:
                    if zb > STATE["best_share_zeros"]: STATE["best_share_zeros"] = zb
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
                    strat.handle(msg)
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
PAGE = """<!doctype html><html lang=de><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>ckpool Solo-Miner</title>
<style>
 body{{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;margin:0;padding:24px}}
 h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#8a8f98;font-size:13px;margin-bottom:16px}}
 .grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:18px}}
 .card{{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:14px}}
 .k{{color:#8a8f98;font-size:12px;text-transform:uppercase;letter-spacing:.04em}}
 .v{{font-size:22px;font-weight:600;margin-top:6px}}
 .ok{{color:#4ade80}} .no{{color:#f87171}}
 form{{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:16px;margin-bottom:18px}}
 label{{display:block;font-size:12px;color:#8a8f98;margin:10px 0 4px}}
 input{{background:#0f1115;border:1px solid #2b313c;color:#e6e6e6;border-radius:7px;
        padding:8px 10px;font-size:14px;width:100%;box-sizing:border-box}}
 .row{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}}
 button{{margin-top:14px;background:#2563eb;color:#fff;border:0;border-radius:8px;
         padding:10px 16px;font-size:14px;font-weight:600;cursor:pointer}}
 button.stop{{background:#b91c1c}}
 .warn{{background:#2a1f10;border:1px solid #4a3410;color:#f5c26b;border-radius:10px;
        padding:12px;font-size:13px;margin-bottom:18px}}
 .log{{background:#181b22;border:1px solid #262b34;border-radius:10px;padding:14px;
       font-family:ui-monospace,monospace;font-size:12px;line-height:1.6;
       max-height:280px;overflow:auto;white-space:pre-wrap}}
 .flex{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}
</style></head><body>
<h1>SHA-256d Solo-Miner</h1>
<div class=sub>{minestate} &nbsp;|&nbsp; Pool: {pool} &nbsp;|&nbsp; {addr}</div>
<div class=warn>Lernprojekt: Auf echter Bitcoin-Difficulty ist ein Blockfund mit CPU praktisch ausgeschlossen.</div>

<div class=grid>
 <div class=card><div class=k>Verbindung</div><div class="v {ccls}">{conn}</div></div>
 <div class=card><div class=k>Backend</div><div class=v style="font-size:16px">{backend}</div></div>
 <div class=card><div class=k>Hashrate</div><div class=v>{hr}</div></div>
 <div class=card><div class=k>Aktive Threads</div><div class=v>{athreads}</div></div>
 <div class=card><div class=k>Difficulty</div><div class=v>{diff}</div></div>
 <div class=card><div class=k>Shares akz.</div><div class=v>{acc}</div></div>
 <div class=card><div class=k>Shares abg.</div><div class=v>{rej}</div></div>
 <div class=card><div class=k>Beste Nullbits</div><div class=v>{best}</div></div>
 <div class=card><div class=k>Laufzeit</div><div class=v>{up}</div></div>
</div>

<form onsubmit="return save(event)">
 <div class=flex>
   <button type=button class="{togcls}" onclick="toggle()">{togtxt}</button>
   <span style="color:#8a8f98;font-size:13px">Mining {onoff}</span>
 </div>
 <div class=row>
   <div><label>Threads (1-{maxthreads})</label>
     <input id=threads type=number min=1 max={maxthreads} value="{threads}"></div>
   <div><label>Worker-Name</label>
     <input id=worker value="{worker}"></div>
 </div>
 <label>BTC-Adresse (Stratum-Benutzer)</label>
 <input id=btc value="{btc}">
 <div class=row>
   <div><label>Pool-Host</label><input id=poolurl value="{poolurl}"></div>
   <div><label>Pool-Port</label><input id=poolport type=number value="{poolport}"></div>
 </div>
 <label>Wunsch-Difficulty (0 = Pool entscheiden lassen; Pool kann nach oben begrenzen)</label>
 <input id=suggestdiff type=number min=0 step=any value="{suggestdiff}">
 <button type=submit>Einstellungen speichern &amp; anwenden</button>
 <span id=msg style="margin-left:12px;color:#4ade80;font-size:13px"></span>
</form>

<div class=log>{log}</div>

<script>
async function save(e){{
  e.preventDefault();
  const body={{
    threads:parseInt(document.getElementById('threads').value),
    worker_name:document.getElementById('worker').value,
    btc_address:document.getElementById('btc').value,
    pool_url:document.getElementById('poolurl').value,
    pool_port:parseInt(document.getElementById('poolport').value),
    suggest_diff:parseFloat(document.getElementById('suggestdiff').value)
  }};
  const r=await fetch('/api/config',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}});
  document.getElementById('msg').textContent = r.ok ? 'Gespeichert.' : 'Fehler.';
  setTimeout(()=>location.reload(),800);
  return false;
}}
async function toggle(){{
  await fetch('/api/toggle',{{method:'POST'}});
  setTimeout(()=>location.reload(),400);
}}
setInterval(()=>{{if(!/INPUT/.test(document.activeElement.tagName))location.reload();}},4000);
</script>
</body></html>"""

def fmt_hr(hs):
    for u in ["H/s","kH/s","MH/s","GH/s"]:
        if hs < 1000: return f"{hs:.1f} {u}"
        hs/=1000
    return f"{hs:.1f} TH/s"

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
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
        if self.path=="/api/state":
            with STATE_LOCK: s={k:v for k,v in STATE.items() if k!="_thr"}
            with CONFIG_LOCK: s["config"]=dict(CONFIG)
            return self._json(200,s)
        with STATE_LOCK: s=dict(STATE)
        with CONFIG_LOCK: c=dict(CONFIG)
        up=int(time.time()-s["started"])
        html=PAGE.format(
            minestate=("Mining laeuft" if c["mining_on"] else "Mining pausiert"),
            pool=f'{c["pool_url"]}:{c["pool_port"]}',
            addr=(c["btc_address"] or "(keine Adresse)")+"."+c["worker_name"],
            conn="verbunden" if s["connected"] else "getrennt",
            ccls="ok" if s["connected"] else "no",
            backend=s.get("backend","?"),
            hr=fmt_hr(s["hashrate"]), athreads=s["active_threads"],
            diff=f'{s["difficulty"]:.0f}' if s["difficulty"] else "-",
            acc=s["shares_accepted"], rej=s["shares_rejected"], best=s["best_share_zeros"],
            up=f"{up//3600}h {up%3600//60}m {up%60}s",
            togcls="stop" if c["mining_on"] else "",
            togtxt="Stoppen" if c["mining_on"] else "Starten",
            onoff="ein" if c["mining_on"] else "aus",
            maxthreads=(os.cpu_count() or 1),
            threads=c["threads"], worker=c["worker_name"], btc=c["btc_address"],
            poolurl=c["pool_url"], poolport=c["pool_port"],
            suggestdiff=("%g" % c.get("suggest_diff", 0)),
            log="\n".join(reversed(s["log"])) or "(warte auf Ereignisse)",
        ).encode()
        self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length",str(len(html))); self.end_headers(); self.wfile.write(html)

def main():
    port=int(os.environ.get("WEB_PORT","8080"))
    if LIB is not None:
        log(f"Hash-Backend: C-Library ({'SHA-NI' if LIB_HAS_NI else 'Scalar'}) — schnell.")
    else:
        log("Hash-Backend: reines Python (Fallback) — libminer.so nicht gefunden.")
    with STATE_LOCK:
        STATE["backend"] = ("C/SHA-NI" if (LIB and LIB_HAS_NI)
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
