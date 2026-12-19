"""Live regression check for the NUCLEO-F767ZI console on COM11.

Exercises the network commands against the board and local servers on
this PC: ping gateway, DNS, SNTP, TCP echo, TFTP get/put, HTTP GET/POST,
UDP send/listen, the board TCP echo server, traceroute, sniff, DHCP.

Usage: python tools/live_check.py [board_ip] [pc_ip] [gateway]
Defaults: 192.168.64.50 192.168.64.242 192.168.64.1

The board must run current firmware and be connected to the same LAN.
"""
import re
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, sys.path[0])
from f767con import Console

BOARD = sys.argv[1] if len(sys.argv) > 1 else '192.168.64.50'
PC = sys.argv[2] if len(sys.argv) > 2 else '192.168.64.242'
GW = sys.argv[3] if len(sys.argv) > 3 else '192.168.64.1'

TFTP_FILE = b'hello tftp live\n' * 60
HTTP_RESP = (b'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n'
             b'Content-Length: 7\r\n\r\nposted\n')


def fnv1a(data):
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


results = []


def check(name, cond, detail=''):
    results.append((name, bool(cond), detail))
    print(('PASS ' if cond else 'FAIL ') + name +
          ((' -- ' + str(detail)) if (detail and not cond) else ''))


def run_with_trigger(c, cmd, wait, fn, delay=0.8):
    result = {}

    def target():
        time.sleep(delay)
        try:
            result['value'] = fn()
        except Exception as e:
            result['error'] = repr(e)

    th = threading.Thread(target=target, daemon=True)
    th.start()
    out = c.cmd(cmd, wait)
    th.join(3)
    return out, result


# ---- local servers ----------------------------------------------------

def echo_server(state):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('0.0.0.0', 4321))
    ls.listen(1)
    ls.settimeout(20)
    try:
        c, _ = ls.accept()
        c.settimeout(3)
        data = b''
        while True:
            try:
                d = c.recv(2048)
            except socket.timeout:
                break
            if not d:
                break
            data += d
            c.sendall(d)
        state['echo'] = data
        c.close()
    except Exception as e:
        state['echo_err'] = repr(e)
    ls.close()


def http_server(state):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(('0.0.0.0', 8080))
    ls.listen(4)
    ls.settimeout(30)
    reqs = []
    try:
        for _ in range(2):
            c, _ = ls.accept()
            c.settimeout(2)
            req = b''
            while b'\r\n\r\n' not in req:
                d = c.recv(4096)
                if not d:
                    break
                req += d
            head, _, body = req.partition(b'\r\n\r\n')
            cl = 0
            for line in head.split(b'\r\n'):
                if line.lower().startswith(b'content-length:'):
                    cl = int(line.split(b':', 1)[1].strip())
            while len(body) < cl:
                d = c.recv(4096)
                if not d:
                    break
                body += d
            reqs.append((head, body))
            c.sendall(HTTP_RESP)
            c.close()
    except Exception as e:
        state['http_err'] = repr(e)
    ls.close()
    state['http'] = reqs


def tftp_server(state):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('0.0.0.0', 69))
    s.settimeout(0.5)
    got = {}
    served = 0
    try:
        deadline = time.time() + 60
        while served < 2 and time.time() < deadline:
            try:
                d, addr = s.recvfrom(2048)
            except socket.timeout:
                continue
            op = struct.unpack('>H', d[:2])[0]
            fname = d[2:].split(b'\0')[0].decode('ascii', 'replace')
            t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            t.bind(('0.0.0.0', 0))
            t.settimeout(5)
            if op == 1:
                blk = 1
                off = 0
                while True:
                    chunk = TFTP_FILE[off:off + 512]
                    pkt = struct.pack('>HH', 3, blk) + chunk
                    for _ in range(6):
                        t.sendto(pkt, addr)
                        try:
                            r, _ = t.recvfrom(2048)
                        except socket.timeout:
                            continue
                        rop, rblk = struct.unpack('>HH', r[:4])
                        if rop == 4 and rblk == blk:
                            break
                    off += len(chunk)
                    if len(chunk) < 512:
                        break
                    blk += 1
            elif op == 2:
                t.sendto(struct.pack('>HH', 4, 0), addr)
                data = b''
                blk = 1
                while True:
                    r, _ = t.recvfrom(2048)
                    rop, rblk = struct.unpack('>HH', r[:4])
                    if rop == 3 and rblk == blk:
                        data += r[4:]
                        t.sendto(struct.pack('>HH', 4, blk), addr)
                        if len(r) - 4 < 512:
                            break
                        blk += 1
                got[fname] = data
            t.close()
            served += 1
    except Exception as e:
        state['tftp_err'] = repr(e)
    s.close()
    state['tftp'] = got


def main():
    with Console() as c:
        c.cmd('ifconfig %s' % BOARD, 0.4)
        c.cmd('ifconfig mask 255.255.255.0', 0.3)
        c.cmd('ifconfig gw %s' % GW, 0.3)
        c.cmd('ifconfig dns %s' % GW, 0.3)
        info = ''
        for _ in range(20):                # forced 100M: link up in ms
            info = c.cmd('ifconfig', 0.25)
            if 'link up' in info:
                break
            time.sleep(0.1)
        check('link up', 'link up' in info, info)

        out = c.cmd('ping %s 3' % GW, 5.0)
        check('ping gateway', '3/3' in out and 'loss 0%' in out, out)

        out = c.cmd('dns example.com %s' % GW, 4.0)
        check('dns', re.search(r' is \d+\.\d+\.\d+\.\d+', out) is not None, out)

        out = c.cmd('traceroute %s 3' % GW, 6.0)
        check('traceroute gateway', 'reached' in out and GW in out, out)

        out = c.cmd('ping example.com 1', 5.0)
        check('ping by name', ' is ' in out and 'reply from' in out, out)

        out = c.cmd('sntp 216.239.35.0', 4.0)
        check('sntp', ' utc' in out, out)

        st = {}
        th = threading.Thread(target=echo_server, args=(st,), daemon=True)
        th.start()
        time.sleep(0.3)
        out = c.cmd('tcpecho %s 4321 hello live tcp echo' % PC, 4.0)
        th.join(3)
        check('tcpecho', '19/19 bytes echoed' in out and
              st.get('echo') == b'hello live tcp echo', (out, st))

        st = {}
        th = threading.Thread(target=tftp_server, args=(st,), daemon=True)
        th.start()
        time.sleep(0.3)
        out = c.cmd('tftp get %s live.txt' % PC, 4.0)
        check('tftp get', ('fnv1a %08x' % fnv1a(TFTP_FILE)) in out, out)
        out = c.cmd('tftp put %s up.txt live tftp upload test' % PC, 4.0)
        check('tftp put', 'sent 21 bytes' in out and
              st.get('tftp', {}).get('up.txt') == b'live tftp upload test',
              (out, st))
        th.join(3)

        st = {}
        th = threading.Thread(target=http_server, args=(st,), daemon=True)
        th.start()
        time.sleep(0.3)
        out = c.cmd('httpget %s 8080 /live' % PC, 3.0)
        check('httpget', 'status 200' in out and 'posted' in out, out)
        out = c.cmd('httppost %s 8080 /api/echo hello live post body' % PC, 3.0)
        check('httppost', 'status 200' in out and
              any(b == b'hello live post body' for _, b in st.get('http', [])),
              (out, st))
        th.join(3)

        recv = {}

        def udp_recv():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', 9999))
            s.settimeout(6)
            try:
                recv['data'], _ = s.recvfrom(2048)
            except Exception as e:
                recv['err'] = repr(e)
            s.close()

        th = threading.Thread(target=udp_recv, daemon=True)
        th.start()
        time.sleep(0.3)
        out = c.cmd('udpsend %s 9999 hello from board' % PC, 2.0)
        th.join(3)
        check('udpsend', '16 bytes' in out and
              recv.get('data') == b'hello from board', (out, recv))

        def udp_send():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for k in range(2):
                s.sendto(('hello live udp %d' % k).encode(), (BOARD, 5001))
                time.sleep(0.2)
            s.close()

        out, _ = run_with_trigger(c, 'udplisten 5001 3', 4.5, udp_send)
        check('udplisten', '2 datagrams' in out and
              'hello live udp 1' in out, out)

        def tcp_to_board():
            s = socket.socket()
            s.settimeout(5)
            s.connect((BOARD, 5000))
            s.sendall(b'hello tcpserve!')
            got = b''
            while len(got) < 15:
                d = s.recv(1024)
                if not d:
                    break
                got += d
            s.close()
            return got

        out, res = run_with_trigger(c, 'tcpserve 5000 8', 6.0, tcp_to_board)
        check('tcpserve', 'served 1 connection' in out and
              res.get('value') == b'hello tcpserve!', (out, res))

        c.cmd('ping %s 1' % GW, 2.0)
        out = c.cmd('arp -a', 0.4)
        check('arp -a', GW in out and 'ttl' in out, out)

        out = c.cmd('mtr %s 2 5' % GW, 4.5)
        check('mtr', 'mtr: reached' in out and GW in out and 'loss' in out, out)

        scan_state = {}

        def scan_srv():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', 4335))
            s.listen(1)
            s.settimeout(5)
            try:
                c2, _ = s.accept()
                c2.close()
            except Exception as e:
                scan_state['err'] = repr(e)
            s.close()

        th = threading.Thread(target=scan_srv, daemon=True)
        th.start()
        time.sleep(0.2)
        out = c.cmd('tcpscan %s 4335-4336 300' % PC, 2.5)
        th.join(2)
        check('tcpscan', ':4335' in out and 'open 1' in out, out)

        tx_state = {}

        def rate_sink():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', 4337))
            s.listen(1)
            s.settimeout(5)
            try:
                c2, _ = s.accept()
                c2.settimeout(1)
                n = 0
                while True:
                    try:
                        d = c2.recv(65536)
                    except socket.timeout:
                        break
                    if not d:
                        break
                    n += len(d)
                c2.close()
                tx_state['n'] = n
            except Exception as e:
                tx_state['err'] = repr(e)
            s.close()

        th = threading.Thread(target=rate_sink, daemon=True)
        th.start()
        time.sleep(0.2)
        out = c.cmd('tcprate tx %s 4337 1' % PC, 3.5)
        th.join(2)
        check('tcprate tx', 'tcprate tx:' in out and
              tx_state.get('n', 0) > 4096 and 'Mbit/s' in out,
              (out, tx_state))

        def rate_source():
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0', 4338))
            s.listen(1)
            s.settimeout(5)
            try:
                c2, _ = s.accept()
                left = 100000
                block = b'R' * 512
                while left > 0:
                    n = 512 if left > 512 else left
                    c2.sendall(block[:n])
                    left -= n
                try:
                    c2.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                time.sleep(0.2)
                c2.close()
            except Exception:
                pass
            s.close()

        th = threading.Thread(target=rate_source, daemon=True)
        th.start()
        time.sleep(0.2)
        out = c.cmd('tcprate rx %s 4338 2' % PC, 4.0)
        th.join(3)
        check('tcprate rx', 'tcprate rx: 100000 B' in out and
              'Mbit/s' in out, out)

        out = c.cmd('tcpserve 5010 8 bg', 0.5)
        c.cmd('udplisten 5011 8 bg', 0.5)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b'bg udp', (BOARD, 5011))
        s.close()
        time.sleep(0.3)
        ns = c.cmd('netstat', 0.5)
        check('netstat sockets', ':5010' in ns and ':5011' in ns and
              'LISTEN' in ns and 'UDP' in ns, (out, ns))

        def udp_filter():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _ in range(2):
                s.sendto(b'filter me', (BOARD, 5012))
                time.sleep(0.1)
            s.close()

        out, _ = run_with_trigger(c, 'sniff 2 udp host %s port 5012' % PC,
                                  3.2, udp_filter, delay=0.4)
        check('sniff filter', 'UDP' in out and ':5012' in out, out)

        def ping_board():
            subprocess.run(['ping', '-n', '3', '-w', '400', BOARD],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        out, _ = run_with_trigger(c, 'sniff 3 icmp', 4.5, ping_board, delay=0.5)
        check('sniff', 'ICMP echo-req' in out, out)

        out = c.cmd('dhcp', 10.0)
        ok = ('dhcp: ' in out and 'failed' not in out and
              re.search(r'dhcp: \d+\.\d+\.\d+\.\d+/', out) is not None)
        check('dhcp', ok, out)
        # restore the static configuration for the next run
        c.cmd('ifconfig %s' % BOARD, 0.3)
        c.cmd('ifconfig gw %s' % GW, 0.3)
        c.cmd('ifconfig dns %s' % GW, 0.3)

    failed = [r for r in results if not r[1]]
    print('\n%d/%d checks passed' % (len(results) - len(failed), len(results)))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
