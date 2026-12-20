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
    return render_template_string(HTML_EXPLORER)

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

if __name__ == "__main__":
    threading.Thread(target=StratumServerNXC(node, port=3333).start, daemon=True).start()
    print("=== NEXACORE (NXC) BITCOIN-GRADE NODE AKTIF ===")
    print("Web Explorer & Wallet : http://127.0.0.1:8333")
    print("ASIC / CPU Stratum    : stratum+tcp://0.0.0.0:3333")
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 7860)))
