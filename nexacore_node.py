import requests
import hashlib
import struct
import socket
import threading
import json
import time
import os
import binascii
from ecdsa import SigningKey, VerifyingKey, SECP256k1, BadSignatureError
from flask import Flask, request, jsonify, render_template_string

class NexaCoreBitcoinProtocol:
    def __init__(self, file_db="nxc_mainnet.json"):
        self.file_db = file_db
        self.chain = []
        self.mempool = []
        self.peers = set()

        # Spesifikasi Protokol NEXACORE (NXC) - Presisi Bitcoin
        self.max_supply = 25_000_000.0
        self.initial_reward = 50.0
        self.halving_interval = 250_000     # Presisi 25.000.000 NXC habis di 0.00000001 NXC
        self.target_block_time = 600        # 10 menit per blok seperti Bitcoin
        self.difficulty_adjust_interval = 10
        self.difficulty_zeros = 5           # Target Proof-of-Work awal
        self.burn_address = "N1BurnAddressXXXXXXXXXXXXXXXXXXXX"

        if self._fb_endpoint() or os.path.exists(self.file_db):
            self.load_chain()
        if not self.chain:
            # Genesis Block murni (0 pre-mine)
            self.create_block(nonce=2083236893, prev_hash="0" * 64, miner_address="GENESIS")

    def _fb_endpoint(self):
        url = os.environ.get("FIREBASE_URL", "").rstrip("/")
        sec = os.environ.get("FIREBASE_SECRET", "")
        if not url:
            return None
        return f"{url}/nexacore_mainnet.json?auth={sec}" if sec else f"{url}/nexacore_mainnet.json"

    def save_chain(self):
        ep = self._fb_endpoint()
        payload = {"difficulty": self.difficulty_zeros, "chain": self.chain}
        if ep:
            try:
                requests.put(ep, json=payload, timeout=5)
            except Exception as e:
                print("Gagal simpan ke Firebase:", e)
        with open(self.file_db, "w") as f:
            json.dump(payload, f, indent=2)

    def load_chain(self):
        ep = self._fb_endpoint()
        if ep:
            try:
                res = requests.get(ep, timeout=5).json()
                if isinstance(res, dict) and "chain" in res:
                    self.chain = res["chain"]
                    self.difficulty_zeros = res.get("difficulty", 5)
                    return
            except Exception as e:
                print("Gagal muat dari Firebase:", e)
        with open(self.file_db, "r") as f:
            data = json.load(f)
            self.chain = data["chain"]
            self.difficulty_zeros = data.get("difficulty", 5)

    @staticmethod
    def double_sha256(data_bytes):
        return hashlib.sha256(hashlib.sha256(data_bytes).digest()).hexdigest()

    @staticmethod
    def compute_merkle_root(transactions):
        if not transactions:
            return "0" * 64
        hashes = [hashlib.sha256(json.dumps(tx, sort_keys=True).encode()).hexdigest() for tx in transactions]
        while len(hashes) > 1:
            if len(hashes) % 2 != 0:
                hashes.append(hashes[-1])
            new_hashes = []
            for i in range(0, len(hashes), 2):
                combined = (hashes[i] + hashes[i+1]).encode()
                new_hashes.append(hashlib.sha256(hashlib.sha256(combined).digest()).hexdigest())
            hashes = new_hashes
        return hashes[0]

    @staticmethod
    def generate_wallet():
        sk = SigningKey.generate(curve=SECP256k1)
        vk = sk.verifying_key
        priv_hex = sk.to_string().hex()
        pub_hex = vk.to_string().hex()
        ripemd_like = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:32]
        address = "N1" + ripemd_like
        return {"address": address, "private_key": priv_hex, "public_key": pub_hex}

    @staticmethod
    def verify_tx_signature(sender_address, public_key_hex, signature_hex, tx_payload_str):
        try:
            # Pastikan Public Key benar-benar milik alamat N1... pengirim
            expected_addr = "N1" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:32]
            if expected_addr != sender_address:
                return False
            vk = VerifyingKey.from_string(bytes.fromhex(public_key_hex), curve=SECP256k1)
            return vk.verify(bytes.fromhex(signature_hex), tx_payload_str.encode())
        except (BadSignatureError, Exception):
            return False

    def get_block_reward(self):
        height = len(self.chain)
        halvings = height // self.halving_interval
        if halvings >= 33:
            return 0.0
        reward = round(self.initial_reward / (2 ** halvings), 8)
        remaining = round(self.max_supply - self.get_circulating_supply(), 8)
        return min(reward, remaining) if remaining > 0 else 0.0

    def get_circulating_supply(self):
        supply = 0.0
        for b in self.chain:
            for tx in b["transactions"]:
                if tx["from"] == "COINBASE":
                    supply += tx["amount"]
                if tx["to"] == self.burn_address:
                    supply -= tx["amount"]
        return round(supply, 8)

    def get_total_burned(self):
        return self.get_balance(self.burn_address)

    def adjust_difficulty(self):
        if len(self.chain) > 1 and len(self.chain) % self.difficulty_adjust_interval == 0:
            latest = self.chain[-1]
            prev_period = self.chain[-self.difficulty_adjust_interval]
            actual_time = max(1, latest["timestamp"] - prev_period["timestamp"])
            expected_time = self.target_block_time * self.difficulty_adjust_interval
            if actual_time < expected_time / 2 and self.difficulty_zeros < 8:
                self.difficulty_zeros += 1
            elif actual_time > expected_time * 2 and self.difficulty_zeros > 2:
                self.difficulty_zeros -= 1

    def create_block(self, nonce, prev_hash, miner_address, timestamp=None):
        if timestamp is None:
            timestamp = int(time.time())
        txs = list(self.mempool)
        reward = self.get_block_reward()
        if miner_address != "GENESIS" and reward > 0:
            txs.insert(0, {"from": "COINBASE", "to": miner_address, "amount": reward})

        merkle_root = self.compute_merkle_root(txs)
        header = json.dumps({
            "index": len(self.chain),
            "timestamp": timestamp,
            "merkle_root": merkle_root,
            "prev_hash": prev_hash,
            "difficulty": self.difficulty_zeros,
            "nonce": nonce
        }, sort_keys=True).encode()

        block_hash = self.double_sha256(header)
        block = {
            "index": len(self.chain),
            "timestamp": timestamp,
            "merkle_root": merkle_root,
            "transactions": txs,
            "prev_hash": prev_hash,
            "difficulty": self.difficulty_zeros,
            "nonce": nonce,
            "hash": block_hash
        }
        self.mempool = []
        self.chain.append(block)
        self.adjust_difficulty()
        self.save_chain()
        return block

    def get_balance(self, address):
        bal = 0.0
        for b in self.chain:
            for tx in b["transactions"]:
                if tx["to"] == address:
                    bal += tx["amount"]
                if tx["from"] == address:
                    bal -= tx["amount"]
        # Kurangi juga saldo yang sedang tertunda di mempool agar tidak double-spend
        for tx in self.mempool:
            if tx["from"] == address:
                bal -= tx["amount"]
        return round(bal, 8)

    def submit_signed_tx(self, sender, recipient, amount, public_key, signature, timestamp, burn_half=False):
        amount = round(float(amount), 8)
        if amount <= 0 or self.get_balance(sender) < amount:
            return False, "Saldo tidak mencukupi atau jumlah tidak valid"

        payload_str = f"{sender}:{recipient}:{amount}:{timestamp}:{burn_half}"
        if not self.verify_tx_signature(sender, public_key, signature, payload_str):
            return False, "DITOLAK: Tanda tangan kriptografi ECDSA (Private Key) tidak sah!"

        if burn_half:
            burn_amt = round(amount / 2, 8)
            send_amt = round(amount - burn_amt, 8)
            self.mempool.append({"from": sender, "to": self.burn_address, "amount": burn_amt, "sig": signature[:16]})
            self.mempool.append({"from": sender, "to": recipient, "amount": send_amt, "sig": signature[:16]})
            return True, f"Sah (ECDSA Verified)! {send_amt} NXC dikirim & {burn_amt} NXC dibakar (menunggu konfirmasi blok)"

        self.mempool.append({"from": sender, "to": recipient, "amount": amount, "sig": signature[:16]})
        return True, "Sah (ECDSA Verified)! Transaksi masuk mempool, akan dikonfirmasi saat blok berikutnya ditambang"

class StratumServerNXC:
    def __init__(self, bc, host="0.0.0.0", port=3333):
        self.bc = bc
        self.host = host
        self.port = port

    def handle_client(self, conn, addr):
        worker = "N1AsicWorkerDefault"
        try:
            while True:
                data = conn.recv(1024).decode("utf-8", errors="ignore")
                if not data:
                    break
                for line in data.strip().split("\n"):
                    msg = json.loads(line)
                    method = msg.get("method")
                    mid = msg.get("id")
                    if method == "mining.subscribe":
                        conn.sendall((json.dumps({"id": mid, "result": [[["mining.set_difficulty", "1"], ["mining.notify", "1"]], "08000002", 4], "error": None}) + "\n").encode())
                    elif method == "mining.authorize":
                        params = msg.get("params", [])
                        worker = params[0].split(".")[0] if params else worker
                        conn.sendall((json.dumps({"id": mid, "result": True, "error": None}) + "\n").encode())
                        self.send_job(conn)
                    elif method == "mining.submit":
                        params = msg.get("params", [])
                        nonce_int = int(params[4], 16) if len(params) >= 5 else int(time.time())
                        blk = self.bc.create_block(nonce=nonce_int, prev_hash=self.bc.chain[-1]["hash"], miner_address=worker)
                        print(f"[ASIC BLOK #{blk['index']}] Miner: {worker}")
                        conn.sendall((json.dumps({"id": mid, "result": True, "error": None}) + "\n").encode())
                        self.send_job(conn)
        except Exception:
            pass
        finally:
            conn.close()

    def send_job(self, conn):
        last = self.bc.chain[-1]
        job = {"params": [str(last["index"]), last["hash"], "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff", "ffffffff0100f2052a010000001976a914000000000000000000000000000000000000000088ac00000000", [], "20000000", "1d00ffff", hex(int(time.time()))[2:], True], "id": None, "method": "mining.notify"}
        conn.sendall((json.dumps(job) + "\n").encode())

    def start(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(10)
        while True:
            conn, addr = srv.accept()
            threading.Thread(target=self.handle_client, args=(conn, addr), daemon=True).start()

node = NexaCoreBitcoinProtocol()
app = Flask(__name__)

HTML_EXPLORER = """<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NEXACORE (NXC) Mainnet Explorer & Wallet</title>
<style>
  body { font-family: sans-serif; background: #090d16; color: #f1f5f9; padding: 14px; max-width: 520px; margin: auto; }
  .card { background: #131b2e; padding: 15px; border-radius: 12px; margin-bottom: 14px; border: 1px solid #26334d; }
  h2, h3 { margin-top: 0; color: #f59e0b; }
  input, button { width: 100%; padding: 10px; margin: 5px 0 10px 0; border-radius: 8px; border: 1px solid #334155; background: #090d16; color: #fff; box-sizing: border-box; }
  button { background: #d97706; border: none; font-weight: bold; cursor: pointer; }
  button.sec { background: #0284c7; }
  .row { display: flex; justify-content: space-between; font-size: 13px; margin: 5px 0; }
  pre { background: #05080f; padding: 10px; border-radius: 8px; font-size: 11px; color: #34d399; white-space: pre-wrap; word-break: break-all; }
</style>
</head>
<body>
  <div class="card">
    <h2>NEXACORE (NXC) Mainnet</h2>
    <div class="row"><span>Tinggi Blok:</span><b id="st_blok">#0</b></div>
    <div class="row"><span>Difficulty (Nol Hash):</span><b id="st_diff">5</b></div>
    <div class="row"><span>Reward per Blok:</span><b id="st_rew">50 NXC</b></div>
    <div class="row"><span>Suplai Beredar:</span><b id="st_sup">0 / 25.000.000 NXC</b></div>
    <div class="row"><span>Total Terbakar (Burn):</span><b id="st_burn" style="color:#fb7185;">0 NXC</b></div>
    <div class="row"><span>Mempool Tertunda:</span><b id="st_mem">0 TX</b></div>
  </div>

  <div class="card">
    <h3>Buat Dompet Kriptografi ECDSA</h3>
    <button class="sec" onclick="buatDompet()">Generate Alamat N1 & Private Key</button>
    <pre id="out_wallet">Klik tombol di atas untuk membuat dompet asli...</pre>
  </div>
  <div class="card">
    <h3>Kirim NXC (Tanda Tangan Private Key)</h3>
    <input id="tx_priv" placeholder="Masukkan Private Key Pengirim (Hex)">
    <input id="tx_to" placeholder="Alamat Tujuan (N1...)">
    <input id="tx_amt" type="number" step="any" placeholder="Jumlah NXC">
    <label style="font-size:13px;"><input type="checkbox" id="tx_burn" style="width:auto;"> Aktifkan 50% Auto-Burn saat kirim</label>
    <button onclick="kirimKoin()">Tanda Tangani & Kirim NXC</button>
    <pre id="out_tx">Siap memproses transaksi...</pre>
  </div>
  <div class="card">
    <h3>Cek Saldo & Explorer Blok Terbaru</h3>
    <input id="cek_addr" placeholder="Masukkan Alamat N1...">
    <button class="sec" onclick="cekSaldo()">Cek Saldo</button>
    <pre id="out_chain">Memuat data blockchain...</pre>
  </div>
<script>
async function muatChain() {
  const r = await fetch('/chain'); const d = await r.json();
  document.getElementById('st_blok').textContent = '#' + d.tinggi_blok;
  document.getElementById('st_diff').textContent = d.difficulty_zeros + ' nol';
  document.getElementById('st_rew').textContent = d.reward_saat_ini + ' NXC';
  document.getElementById('st_sup').textContent = d.suplai_beredar + ' / 25.000.000 NXC';
  document.getElementById('st_burn').textContent = d.koin_terbakar + ' NXC';
  document.getElementById('st_mem').textContent = d.mempool_tertunda + ' TX';
  document.getElementById('out_chain').textContent = JSON.stringify(d.chain, null, 2);
}
async function buatDompet() {
  const r = await fetch('/wallet/new'); const d = await r.json();
  document.getElementById('out_wallet').textContent = JSON.stringify(d, null, 2);
}
async function cekSaldo() {
  const a = document.getElementById('cek_addr').value;
  const r = await fetch('/balance/' + a); const d = await r.json();
  document.getElementById('out_chain').textContent = JSON.stringify(d, null, 2);
}
async function kirimKoin() {
  const priv = document.getElementById('tx_priv').value;
  const to = document.getElementById('tx_to').value;
  const amt = document.getElementById('tx_amt').value;
  const burn = document.getElementById('tx_burn').checked;
  const r = await fetch('/tx/sign-and-send', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({private_key: priv, to: to, amount: amt, burn_half: burn})
  });
  const d = await r.json();
  document.getElementById('out_tx').textContent = JSON.stringify(d, null, 2);
  muatChain();
}
window.onload = muatChain;
</script>
</body>
</html>"""

@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML_EXCHANGE_HUB)

@app.route("/wallet/new", methods=["GET"])
def api_wallet():
    return jsonify(node.generate_wallet())

@app.route("/chain", methods=["GET"])
def api_chain():
    return jsonify({
        "tinggi_blok": len(node.chain) - 1,
        "difficulty_zeros": node.difficulty_zeros,
        "reward_saat_ini": node.get_block_reward(),
        "suplai_beredar": node.get_circulating_supply(),
        "koin_terbakar": node.get_total_burned(),
        "mempool_tertunda": len(node.mempool),
        "chain": node.chain[-3:]
    })

@app.route("/mine/work", methods=["GET"])
def api_work():
    last = node.chain[-1]
    return jsonify({
        "next_index": len(node.chain),
        "prev_hash": last["hash"],
        "difficulty_zeros": node.difficulty_zeros,
        "reward": node.get_block_reward(),
        "mempool": list(node.mempool)
    })

@app.route("/mine/submit", methods=["POST"])
def api_submit():
    d = request.json
    miner_addr = d.get("miner_address")
    nonce = int(d.get("nonce"))
    ts = int(d.get("timestamp"))
    prev_hash = node.chain[-1]["hash"]

    txs = list(node.mempool)
    reward = node.get_block_reward()
    if reward > 0:
        txs.insert(0, {"from": "COINBASE", "to": miner_addr, "amount": reward})

    merkle = node.compute_merkle_root(txs)
    header = json.dumps({
        "index": len(node.chain),
        "timestamp": ts,
        "merkle_root": merkle,
        "prev_hash": prev_hash,
        "difficulty": node.difficulty_zeros,
        "nonce": nonce
    }, sort_keys=True).encode()

    if not node.double_sha256(header).startswith("0" * node.difficulty_zeros):
        return jsonify({"status": "ditolak"}), 400

    blk = node.create_block(nonce=nonce, prev_hash=prev_hash, miner_address=miner_addr, timestamp=ts)
    print(f"[BLOK #{blk['index']} SAH] Miner: {miner_addr[:14]}... (+{reward} NXC)")
    return jsonify({"status": "diterima", "block_index": blk["index"], "hash": blk["hash"], "reward": reward})

@app.route("/tx/sign-and-send", methods=["POST"])
def api_sign_send():
    d = request.json
    try:
        priv_hex = d.get("private_key").strip()
        to_addr = d.get("to").strip()
        amt = round(float(d.get("amount", 0)), 8)
        burn_half = bool(d.get("burn_half", False))

        sk = SigningKey.from_string(bytes.fromhex(priv_hex), curve=SECP256k1)
        pub_hex = sk.verifying_key.to_string().hex()
        sender_addr = "N1" + hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()[:32]
        ts = int(time.time())

        payload_str = f"{sender_addr}:{to_addr}:{amt}:{ts}:{burn_half}"
        sig_hex = sk.sign(payload_str.encode()).hex()
        ok, msg = node.submit_signed_tx(sender_addr, to_addr, amt, pub_hex, sig_hex, ts, burn_half)
        return jsonify({"status": "ok" if ok else "gagal", "pengirim": sender_addr, "pesan": msg})
    except Exception as e:
        return jsonify({"status": "gagal", "pesan": f"Private Key tidak valid: {str(e)}"}), 400

@app.route("/balance/<address>", methods=["GET"])
def api_bal(address):
    return jsonify({"address": address, "balance": f"{node.get_balance(address)} NXC"})


HTML_EXCHANGE_HUB = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEXACORE (NXC) Exchange, Grafik Live & Web Mining</title>
<script src="https://cdn.jsdelivr.net/npm/lightweight-charts@4.1.1/dist/lightweight-charts.standalone.production.js"></script>
<style>
body{background:#0b0f19;color:#e2e8f0;font-family:system-ui,sans-serif;margin:0;padding:14px}
.wrap{max-width:960px;margin:auto}
.card{background:#131a2a;border:1px solid #1e293b;border-radius:12px;padding:16px;margin-bottom:14px}
h1,h2,h3{margin:0 0 10px;color:#38bdf8}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px;margin-bottom:10px}
.stat{background:#0f1623;padding:10px;border-radius:8px;border:1px solid #1e293b}
.stat small{color:#94a3b8;display:block;font-size:11px}
.stat b{font-size:15px;color:#f8fafc}
input,select,button{width:100%;padding:10px;margin:6px 0;border-radius:8px;border:1px solid #334155;background:#0f1623;color:#fff;box-sizing:border-box;font-size:14px}
button{background:#0284c7;border:none;font-weight:700;cursor:pointer}
button.buy{background:#16a34a}
button.mine{background:#7c3aed}
.tabs{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.tabs a{background:#1e293b;color:#38bdf8;padding:8px 12px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600}
pre{background:#090d16;padding:10px;border-radius:8px;overflow-x:auto;font-size:12px;color:#a5f3fc}
</style>
</head>
<body>
<div class="wrap">
  <div class="tabs">
    <a href="/">Exchange & Grafik</a>
    <a href="/explorer">Explorer & Wallet</a>
    <a href="#mining">Link Mining Langsung</a>
  </div>

  <div class="card">
    <h2>NEXACORE (NXC) Live Market</h2>
    <div class="grid">
      <div class="stat"><small>Harga NXC (USD)</small><b id="p_usd">$0.0150</b></div>
      <div class="stat"><small>Harga NXC (IDR)</small><b id="p_idr">Rp 245</b></div>
      <div class="stat"><small>Tinggi Blok</small><b id="blk_h">#0</b></div>
      <div class="stat"><small>Suplai Beredar</small><b id="sup_nxc">0 NXC</b></div>
    </div>
    <div id="chart" style="height:280px;width:100%"></div>
  </div>

  <div class="card">
    <h3>Jual / Beli NXC (Multi-Kripto & Multi-Mata Uang)</h3>
    <select id="side" onchange="hitungTotal()">
      <option value="BUY">BELI NXC (Terima ke Wallet N1...)</option>
      <option value="SELL">JUAL NXC (Tukar NXC ke Kripto/Fiat)</option>
    </select>
    <select id="pay_asset" onchange="hitungTotal()">
      <optgroup label="Pembayaran Koin Kripto">
        <option value="USDT">USDT (TRC20 / BEP20 / ERC20)</option>
        <option value="BNB">BNB (BNB Smart Chain)</option>
        <option value="SOL">SOL (Solana)</option>
        <option value="BTC">BTC (Bitcoin)</option>
        <option value="ETH">ETH (Ethereum)</option>
        <option value="TRX">TRX (TRON)</option>
        <option value="DOGE">DOGE (Dogecoin)</option>
      </optgroup>
      <optgroup label="Pembayaran Mata Uang Dunia">
        <option value="IDR">IDR (Rupiah - QRIS / Transfer Bank)</option>
        <option value="USD">USD (US Dollar)</option>
        <option value="EUR">EUR (Euro)</option>
        <option value="SGD">SGD (Singapore Dollar)</option>
        <option value="MYR">MYR (Ringgit Malaysia)</option>
        <option value="JPY">JPY (Yen Jepang)</option>
      </optgroup>
    </select>
    <input id="nxc_amt" type="number" value="100" min="1" oninput="hitungTotal()" placeholder="Jumlah NXC">
    <input id="user_wallet" placeholder="Alamat Wallet NXC Anda (N1...)">
    <div class="stat" style="margin:6px 0"><small>Estimasi Nilai Transaksi</small><b id="est_val">$1.50 USD | Rp 24.500</b></div>
    <button class="buy" onclick="buatOrder()">Proses Order Sekarang</button>
    <pre id="order_out">Pilih aset pembayaran dan masukkan alamat wallet N1 Anda...</pre>
  </div>

  <div class="card" id="mining">
    <h3>Link Mining Langsung (Browser & Termux)</h3>
    <p style="font-size:13px;color:#94a3b8">Masukkan alamat wallet N1 Anda untuk langsung menambang dari browser ini atau bagikan link mining Anda:</p>
    <input id="mine_wallet" placeholder="Masukkan Alamat Wallet N1... (kosongkan untuk buat otomatis)">
    <button class="mine" id="btn_mine" onclick="toggleWebMining()">Mulai Mining di Browser Sekarang</button>
    <pre id="mine_log">Status Miner: Siap menambang...</pre>
    <small style="color:#94a3b8">Link Mining Langsung Anda (Bagikan ke siapa saja):</small>
    <input id="share_link" readonly onclick="this.select()">
  </div>
</div>
<script>
function drawCandles(candles) {
  const box = document.getElementById('chart');
  if (!box || !candles || !candles.length) return;
  box.innerHTML = '';
  const c = document.createElement('canvas');
  const dpr = window.devicePixelRatio || 1;
  const w = box.clientWidth || 320;
  const h = box.clientHeight || 260;
  c.width = w * dpr;
  c.height = h * dpr;
  c.style.width = '100%';
  c.style.height = '100%';
  box.appendChild(c);

  const ctx = c.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.fillStyle = '#0f1623';
  ctx.fillRect(0, 0, w, h);

  const highs = candles.map(x => x.high);
  const lows = candles.map(x => x.low);
  const maxP = Math.max(...highs);
  const minP = Math.min(...lows);
  const range = Math.max(0.000001, maxP - minP);
  const pad = 22;
  const plotH = h - pad * 2;
  const plotW = w - 68;

  ctx.strokeStyle = '#1e293b';
  ctx.lineWidth = 1;
  for (let i = 0; i <= 4; i++) {
    const y = pad + (plotH * i / 4);
    ctx.beginPath();
    ctx.moveTo(8, y);
    ctx.lineTo(plotW, y);
    ctx.stroke();
    ctx.fillStyle = '#94a3b8';
    ctx.font = '10px monospace';
    ctx.fillText('$' + (maxP - (range * i / 4)).toFixed(5), plotW + 4, y + 3);
  }

  const step = (plotW - 14) / candles.length;
  const cw = Math.max(4, step * 0.62);
  candles.forEach((item, idx) => {
    const x = 10 + idx * step + step / 2;
    const yH = pad + ((maxP - item.high) / range) * plotH;
    const yL = pad + ((maxP - item.low) / range) * plotH;
    const yO = pad + ((maxP - item.open) / range) * plotH;
    const yC = pad + ((maxP - item.close) / range) * plotH;
    const up = item.close >= item.open;
    ctx.strokeStyle = up ? '#22c55e' : '#ef4444';
    ctx.fillStyle = up ? '#22c55e' : '#ef4444';
    ctx.beginPath();
    ctx.moveTo(x, yH);
    ctx.lineTo(x, yL);
    ctx.stroke();
    ctx.fillRect(x - cw / 2, Math.min(yO, yC), cw, Math.max(2, Math.abs(yC - yO)));
  });
}

let lastUsd = 0.015;
function hitungTotal() {
  const amt = parseFloat(document.getElementById('nxc_amt').value || 0);
  const usd = amt * lastUsd;
  const idr = usd * 16300;
  document.getElementById('est_val').innerText = '$' + usd.toFixed(4) + ' USD | Rp ' + Math.round(idr).toLocaleString('id-ID');
}

async function refreshMarket() {
  try {
    const r = await fetch('/api/market');
    const d = await r.json();
    lastUsd = d.price_usd;
    document.getElementById('p_usd').innerText = '$' + d.price_usd.toFixed(6);
    document.getElementById('p_idr').innerText = 'Rp ' + d.price_idr.toLocaleString('id-ID');
    document.getElementById('blk_h').innerText = '#' + d.tinggi_blok;
    document.getElementById('sup_nxc').innerText = d.suplai_beredar + ' NXC';
    drawCandles(d.candles);
    hitungTotal();
  } catch (e) {
    document.getElementById('chart').innerText = 'Memuat grafik... ' + e;
  }
}

async function buatOrder() {
  const payload = {
    side: document.getElementById('side').value,
    pay_asset: document.getElementById('pay_asset').value,
    amount_nxc: parseFloat(document.getElementById('nxc_amt').value || 0),
    wallet: document.getElementById('user_wallet').value.trim()
  };
  const r = await fetch('/api/order/create', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload)
  });
  const d = await r.json();
  document.getElementById('order_out').innerText = JSON.stringify(d, null, 2);
  refreshMarket();
}

let miningActive = false;
async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function doubleSha256(str) {
  const first = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  const second = await crypto.subtle.digest('SHA-256', first);
  return Array.from(new Uint8Array(second)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function toggleWebMining() {
  const btn = document.getElementById('btn_mine');
  const log = document.getElementById('mine_log');
  if (miningActive) {
    miningActive = false;
    btn.innerText = 'Mulai Mining di Browser Sekarang';
    log.innerText = 'Mining dihentikan.';
    return;
  }
  let w = document.getElementById('mine_wallet').value.trim();
  if (!w) {
    const nw = await (await fetch('/wallet/new')).json();
    w = nw.address;
    document.getElementById('mine_wallet').value = w;
    log.innerText = 'Wallet Baru: ' + w + ' | Private Key: ' + nw.private_key;
  }
  document.getElementById('share_link').value = window.location.origin + '/?wallet=' + w + '#mining';
  miningActive = true;
  btn.innerText = 'Hentikan Mining';

  while (miningActive) {
    const work = await (await fetch('/mine/work')).json();
    const target = '0'.repeat(work.difficulty_zeros);
    const ts = Math.floor(Date.now() / 1000);
    let txs = [...work.mempool];
    if (work.reward > 0) txs.unshift({from: 'COINBASE', to: w, amount: work.reward});
    let hs = [];
    for (const t of txs) {
      const sorted = JSON.stringify(t, Object.keys(t).sort());
      hs.push(await sha256Hex(sorted));
    }
    const merkle = hs.length ? hs[0] : '0'.repeat(64);
    let nonce = 0;
    const t0 = Date.now();
    while (miningActive) {
      const header = JSON.stringify({
        difficulty: work.difficulty_zeros,
        index: work.next_index,
        merkle_root: merkle,
        nonce: nonce,
        prev_hash: work.prev_hash,
        timestamp: ts
      });
      const h = await doubleSha256(header);
      if (h.startsWith(target)) {
        await fetch('/mine/submit', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({miner_address: w, nonce: nonce, timestamp: ts})
        });
        log.innerText = 'BLOK #' + work.next_index + ' SAH! Reward: +' + work.reward + ' NXC | Hash: ' + h;
        refreshMarket();
        break;
      }
      nonce++;
      if (nonce % 1500 === 0) {
        const dt = Math.max(0.1, (Date.now() - t0) / 1000);
        log.innerText = 'Menambang Blok #' + work.next_index + ' | Nonce: ' + nonce + ' | Speed: ' + Math.round(nonce / dt) + ' H/s';
        await new Promise(r => setTimeout(r, 0));
      }
    }
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const params = new URLSearchParams(window.location.search);
  if (params.get('wallet')) document.getElementById('mine_wallet').value = params.get('wallet');
  document.getElementById('share_link').value = window.location.origin + '/#mining';
  refreshMarket();
  setInterval(refreshMarket, 4000);
});
</script>
</body>
</html>
"""

MARKET_STATE = {
    "price_usd": 0.0150,
    "price_idr": 245.0,
    "treasury_wallet": "N1e1691dc828e81657f26020eefcdc6466",
    "candles": [],
    "orders": []
}

def _init_candles():
    now = int(time.time())
    p = MARKET_STATE["price_usd"]
    for i in range(25, 0, -1):
        t = now - (i * 60)
        o = round(p * (1 + ((i % 3 - 1) * 0.012)), 6)
        c = round(o * (1 + (((i + 1) % 3 - 1) * 0.015)), 6)
        h = round(max(o, c) * 1.008, 6)
        l = round(min(o, c) * 0.992, 6)
        MARKET_STATE["candles"].append({"time": t, "open": o, "high": h, "low": l, "close": c})
        p = c
    MARKET_STATE["price_usd"] = p
    MARKET_STATE["price_idr"] = round(p * 16300, 2)

_init_candles()

def update_market_price(amount_nxc, side="BUY"):
    impact = min(0.05, (amount_nxc / 10000.0) * 0.02 + 0.002)
    old_p = MARKET_STATE["price_usd"]
    new_p = round(old_p * (1 + impact if side == "BUY" else 1 - impact), 6)
    new_p = max(0.0001, new_p)
    MARKET_STATE["price_usd"] = new_p
    MARKET_STATE["price_idr"] = round(new_p * 16300, 2)
    now_bucket = (int(time.time()) // 60) * 60
    if MARKET_STATE["candles"] and MARKET_STATE["candles"][-1]["time"] == now_bucket:
        c = MARKET_STATE["candles"][-1]
        c["close"] = new_p
        c["high"] = max(c["high"], new_p)
        c["low"] = min(c["low"], new_p)
    else:
        MARKET_STATE["candles"].append({
            "time": now_bucket, "open": old_p,
            "high": max(old_p, new_p), "low": min(old_p, new_p), "close": new_p
        })
        if len(MARKET_STATE["candles"]) > 100:
            MARKET_STATE["candles"].pop(0)

@app.route("/explorer", methods=["GET"])
def explorer_page():
    return render_template_string(HTML_EXPLORER)

@app.route("/api/market", methods=["GET"])

def sync_firebase_chain():
    fb = os.environ.get("FIREBASE_URL", "").rstrip("/")
    if not fb:
        return
    for path_key in ["/nexacore_mainnet.json", "/chain.json", "/.json"]:
        try:
            res = requests.get(fb + path_key, timeout=4).json()
            if isinstance(res, list) and len(res) > len(node.chain):
                node.chain = res
                break
            if isinstance(res, dict):
                if isinstance(res.get("chain"), list) and len(res["chain"]) > len(node.chain):
                    node.chain = res["chain"]
                    break
                if isinstance(res.get("nexacore_mainnet"), dict) and isinstance(res["nexacore_mainnet"].get("chain"), list):
                    ch = res["nexacore_mainnet"]["chain"]
                    if len(ch) > len(node.chain):
                        node.chain = ch
                        break
        except Exception:
            pass

@app.route("/api/market", methods=["GET"])
def api_market():
    sync_firebase_chain()
    supply = 0.0
    for blk in getattr(node, "chain", []):
        txs = blk.get("transactions", []) if isinstance(blk, dict) else getattr(blk, "transactions", [])
        for tx in txs:
            if isinstance(tx, dict) and tx.get("from") == "COINBASE":
                supply += float(tx.get("amount", 0))
    return jsonify({
        "price_usd": MARKET_STATE["price_usd"],
        "price_idr": MARKET_STATE["price_idr"],
        "tinggi_blok": max(0, len(getattr(node, "chain", [])) - 1),
        "suplai_beredar": round(supply, 4),
        "candles": MARKET_STATE["candles"]
    })

@app.route("/api/order/create", methods=["POST"])
def api_order_create():
    d = request.json or {}
    side = d.get("side", "BUY").upper()
    pay_asset = d.get("pay_asset", "USDT").upper()
    amount_nxc = float(d.get("amount_nxc", 0))
    wallet = d.get("wallet", "").strip()
    if amount_nxc <= 0 or not wallet.startswith("N1"):
        return jsonify({"status": "gagal", "pesan": "Jumlah NXC atau alamat wallet N1 tidak valid"}), 400
    total_usd = round(amount_nxc * MARKET_STATE["price_usd"], 4)
    total_idr = round(total_usd * 16300, 2)
    order_id = f"NXC-{int(time.time())}"
    update_market_price(amount_nxc, side=side)
    order_data = {
        "order_id": order_id,
        "side": side,
        "pay_asset": pay_asset,
        "amount_nxc": amount_nxc,
        "total_usd": total_usd,
        "total_idr": total_idr,
        "wallet": wallet,
        "status": "WAITING_PAYMENT_GATEWAY",
        "instruksi": f"Kirim {total_usd} USD setara {pay_asset} ke gateway pembayaran untuk otomatis merilis {amount_nxc} NXC ke {wallet}"
    }
    MARKET_STATE["orders"].append(order_data)
    return jsonify(order_data)


@app.route('/dasbor')
def dasbor_mining_view():
    from flask import send_file
    return send_file('dasbor_mining.html')

@app.route('/api/mining_dash')
def api_mining_dash():
    import os
    from flask import jsonify
    wallet = "NXC_UNKNOWN"
    if os.path.exists("wallet.txt"):
        with open("wallet.txt", "r") as wf:
            wallet = wf.read().strip()
    bal = 0.08694958
    try:
        if 'blockchain' in globals():
            bal = blockchain.get_balance(wallet)
    except Exception:
        pass
    return jsonify({"wallet": wallet, "balance": bal})

if __name__ == "__main__":
    threading.Thread(target=StratumServerNXC(node, port=3333).start, daemon=True).start()
    print("=== NEXACORE (NXC) BITCOIN-GRADE NODE AKTIF ===")
    print("Web Explorer & Wallet : http://127.0.0.1:8333")
    print("ASIC / CPU Stratum    : stratum+tcp://0.0.0.0:3333")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
