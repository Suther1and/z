import socket, subprocess, threading, concurrent.futures, sys, re, time

def get_candidates():
    cands = []
    # Default gateway first (when Mac is connected to Zeekr hotspot, gateway IS the car!)
    try:
        out = subprocess.check_output(['route', '-n', 'get', 'default'], text=True, stderr=subprocess.DEVNULL)
        m = re.search(r'gateway:\s*([0-9.]+)', out)
        if m: cands.append(m.group(1))
    except Exception: pass
    # Local Wi-Fi subnet /24
    try:
        ip = subprocess.check_output(['ipconfig', 'getifaddr', 'en0'], text=True, stderr=subprocess.DEVNULL).strip()
        if ip and '.' in ip:
            prefix = '.'.join(ip.split('.')[:3]) + '.'
            print(f'Mac Wi-Fi IP: {ip} (scanning {prefix}1..254 for Zeekr :5555)', flush=True)
            for i in range(1, 255):
                h = f'{prefix}{i}'
                if h != ip and h not in cands: cands.append(h)
    except Exception: pass
    # Also ARP table entries
    try:
        arp = subprocess.check_output(['arp', '-an'], text=True, stderr=subprocess.DEVNULL)
        for m in re.finditer(r'\(([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\)', arp):
            h = m.group(1)
            if h not in cands and not h.startswith('100.'): cands.insert(0, h)
    except Exception: pass
    return cands

def probe(host):
    try:
        s = socket.create_connection((host, 5555), timeout=0.45)
        s.close()
        return host
    except Exception:
        return None

def find_zeekr():
    if len(sys.argv) > 1:
        return sys.argv[1]
    while True:
        cands = get_candidates()
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
            for res in ex.map(probe, cands):
                if res:
                    return res
        print('Zeekr :5555 not found yet — checking again in 2s (tap green button in Zeekr USB ADB)...', flush=True)
        time.sleep(2)

def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception: pass
    finally:
        for s in (a, b):
            try: s.close()
            except Exception: pass

def handle(cli, target):
    try:
        srv = socket.create_connection((target, 5555), timeout=8)
        for s in (cli, srv):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=pipe, args=(cli, srv), daemon=True).start()
        pipe(srv, cli)
    except Exception as e:
        print(f'Forward err: {e}', flush=True)
        try: cli.close()
        except Exception: pass

target = find_zeekr()
print(f'>>> FOUND ZEEKR ADB AT {target}:5555! Forwarding 0.0.0.0:5555 -> {target}:5555 <<<', flush=True)
ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(('0.0.0.0', 5555))
ls.listen(16)
while True:
    c, addr = ls.accept()
    threading.Thread(target=handle, args=(c, target), daemon=True).start()