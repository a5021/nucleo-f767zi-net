"""Minimal DHCP server used to exercise the board's DHCP client.

Answers every DISCOVER with an OFFER and every REQUEST with an ACK, so the
client can be validated without touching the router. Run it while issuing
`dhcp` on the board's console.
"""
import socket
import struct
import sys
import time

LEASED = '192.168.64.203'
MASK = '255.255.255.0'
GW = '192.168.64.1'
DNS = '192.168.64.1'
LEASE = 3600


def ip4(s):
    return socket.inet_aton(s)


def reply(req, msg_type):
    r = bytearray(300)
    r[0] = 2                      # BOOTREPLY
    r[1] = req[1]
    r[2] = req[2]
    r[3] = 0
    r[4:8] = req[4:8]             # xid
    r[8:10] = req[8:10]
    r[10:12] = req[10:12]         # keep the broadcast flag
    r[16:20] = ip4(LEASED) if msg_type in (2, 5) else b'\x00' * 4
    r[28:34] = req[28:34]         # chaddr
    r[236:240] = b'\x63\x82\x53\x63'
    o = 240
    r[o:o + 3] = bytes([53, 1, msg_type]); o += 3
    r[o:o + 6] = bytes([54, 4]) + ip4(GW); o += 6
    r[o:o + 6] = bytes([1, 4]) + ip4(MASK); o += 6
    r[o:o + 6] = bytes([3, 4]) + ip4(GW); o += 6
    r[o:o + 6] = bytes([6, 4]) + ip4(DNS); o += 6
    r[o:o + 6] = bytes([51, 4]) + struct.pack('>I', LEASE); o += 6
    r[o] = 255; o += 1
    return bytes(r[:o])


def main():
    secs = float(sys.argv[1]) if len(sys.argv) > 1 else 60.0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(('0.0.0.0', 67))
    s.settimeout(0.5)
    print('dhcpd: listening %.0f s on 67' % secs)
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            d, a = s.recvfrom(1024)
        except socket.timeout:
            continue
        if len(d) < 244 or d[0] != 1:
            continue
        mac = ':'.join('%02x' % b for b in d[28:34])
        # find option 53
        i, mt = 240, 0
        while i + 1 < len(d):
            c, l = d[i], d[i + 1]
            if c == 255:
                break
            if c == 0:
                i += 1
                continue
            if c == 53 and l == 1:
                mt = d[i + 2]
            i += 2 + l
        if mt == 1:
            print('DISCOVER from %s (%s)' % (mac, a[0]))
            s.sendto(reply(d, 2), ('192.168.64.255', 68))
            print('  -> OFFER %s' % LEASED)
        elif mt == 3:
            print('REQUEST from %s' % mac)
            s.sendto(reply(d, 5), ('192.168.64.255', 68))
            print('  -> ACK %s' % LEASED)
        else:
            print('other len %d mt %d from %s' % (len(d), mt, mac))


if __name__ == '__main__':
    main()
