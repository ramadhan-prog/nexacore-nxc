import requests, hashlib, json, time, sys

NODE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8333"
WALLET = sys.argv[2] if len(sys.argv) > 2 else ""

def merkle_root(txs):
	if not txs: return "0" * 64
	hs = [ahash for ahash in [hashlib.sha256(json.dumps(t, sort_keys=True).encode()).hexdigest() for t in txs]]
	while len(hs) > 1:
		if len(hs) % 2 != 0: hs.append(hs[-1])
		hs = [hashlib.sha256(hashlib.sha256((hs[i] + hs[i+1]).encode()).digest()).hexdigest() for i in range(0, len(hs), 2)]
	return hs[0]

if not WALLET:
	w = requests.get(f"{NODE_URL}/wallet/new").json()
	WALLET = w["address"]
	print(f"=== DOMPET ECDSA BARU ===\nAlamat : {WALLET}\nPrivKey : {w['private_key']}\n========================")

print(f"Mining NXC di {NODE_URL} -> {WALLET}")

while True:
	try:
		work = requests.get(f"{NODE_URL}/mine/work", timeout=5).json()
		idx = work["next_index"]
		prev_hash = work["prev_hash"]
		diff = work["difficulty_zeros"]
		reward = work["reward"]
		txs = list(work["mempool"])
		if reward > 0:
			txs.insert(0, {"from": "COINBASE", "to": WALLET, "amount": reward})
		mr = merkle_root(txs)
		target = "0" * diff
		ts = int(time.time())
		nonce = 0
		while True:
			hdr = json.dumps({"index": idx, "timestamp": ts, "merkle_root": mr, "prev_hash": prev_hash, "difficulty": diff, "nonce": nonce}, sort_keys=True).encode()
			h = hashlib.sha256(hashlib.sha256(hdr).digest()).hexdigest()
			if h.startswith(target):
				res = requests.post(f"{NODE_URL}/mine/submit", json={"miner_address": WALLET, "nonce": nonce, "timestamp": ts}).json()
				if res.get("fast") or res.get("status") == "diterima":
					bal = requests.get(f"{NODE_URL}/balance/{WALLET}").json()["balance"]
					print(f"[BLOK #{idx} SAH!] +{reward} NXC | Saldo: {bal}")
				break
			nonce += 1
	except Exception:
		time.sleep(2)
