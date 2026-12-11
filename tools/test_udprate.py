import socket, sys, threading, time
sys.path.insert(0, r'C:\Users\mr.smith\dev\f767-console\tools')
from f767con import Console

BOARD = '192.168.64.50'
PC = '192.168.64.189'
PORT = 5001
PCKG = b'x' * 1472

def main():
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    rx.bind(('0.0.0.0', PORT))
    rx.settimeout(0.2)

    got = [0, 0]
    stop = threading.Event()

    def collect():
        while not stop.is_set():
            try:
                d, _ = rx.recvfrom(2048)
                got[0] += 1
                got[1] += len(d)
            except socket.timeout:
                pass

    with Console() as c:
        c.cmd('ifconfig ' + BOARD, 0.5)
        print(c.cmd('arp', 1.0).strip() if 'arp' else '')

        t = threading.Thread(target=collect, daemon=True)
        t.start()
        print(c.cmd('udprate tx %s %d 3' % (PC, PORT), 8.0).strip())
        time.sleep(0.5)
        stop.set(); t.join(1.0)
        print('PC received: %d pkt, %d B' % (got[0], got[1]))

        # rx direction: PC blasts, board counts
        sending = threading.Event()
        def blast():
            tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sending.set()
            n = 0
            t0 = time.time()
            while time.time() - t0 < 4.0:
                try:
                    tx.sendto(PCKG, (BOARD, PORT))
                    n += 1
                except OSError:
                    pass
            print('PC sent: %d pkt' % n)
        b = threading.Thread(target=blast, daemon=True)
        b.start()
        time.sleep(0.3)
        print(c.cmd('udprate rx %d 3' % PORT, 8.0).strip())
        b.join(6.0)

if __name__ == '__main__':
    main()
