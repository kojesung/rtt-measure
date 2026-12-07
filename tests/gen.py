"""합성 캡처 생성기: 실제 캡처 없이 analyze.py의 판정 규칙을 검증하기 위한 것.

모든 패킷에 TCP timestamp 옵션을 넣고, 클라이언트는 받은 서버 데이터 2개마다 ACK를 보낸다.
서버 패킷의 TSecr는 '그 패킷을 보낼 때 서버에 도착해 있던 가장 최근 클라이언트 패킷'의 TSval이다.
캡처 위치는 클라이언트다. 그래서 네트워크에서 사라진 세그먼트는 캡처에도 없다.

손실 재현:
  burst(..., lose={k})        k번째 세그먼트가 네트워크에서 사라짐(클라이언트도 못 받고 캡처에도 없음)
  retransmit(t)               사라진 세그먼트를 서버가 t에 다시 보냄
  burst(..., uncaptured={k})  클라이언트는 받았지만 tcpdump가 놓침(캡처에만 없음)
  duplicate(t)                서버가 이미 도착한 마지막 세그먼트를 t에 또 보냄(ACK 손실, 이른 RTO, TLP)
클라이언트 ACK는 연속해서 받은 데이터까지만 확인하고, 순서가 어긋나면 즉시 ACK에 SACK 블록을 붙인다.
"""
import bisect, dpkt, socket, struct

C, S = socket.inet_aton('192.168.0.10'), socket.inet_aton('3.3.3.3')
HOST = 'example.com'
T0 = 1_700_000_000.0
SERVER_ISN, CLIENT_ISN = 5000, 1000


def client_hello(host):
    name = host.encode()
    sni = struct.pack('>HB H', len(name) + 3, 0, len(name)) + name
    ext = struct.pack('>HH', 0, len(sni)) + sni
    body = b'\x03\x03' + b'\x00' * 32 + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' + struct.pack('>H', len(ext)) + ext
    hs = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs


class Flow:
    def __init__(self, rtt=0.02, mss=1250, payload=1238, handshake_rtt=None, port=443):
        self.port = port                                # 서버 포트
        self.rtt = rtt                                  # 전송 중 실제 RTT
        self.hs_rtt = handshake_rtt or rtt              # SYN→SYN+ACK (와이파이 절전 해제 등으로 부풀 수 있음)
        self.mss, self.payload = mss, payload
        self.events = []                                # (t, c2s, data, flags, mss_opt, meta)
        self.rtt_from = []                              # [(시각, 그 시각부터의 실제 왕복)] 큐가 쌓여 RTT가 늘어나는 경우
        self.lost_pending = []                          # 사라졌고 아직 다시 보내지 않은 세그먼트 표식
        self._token = 0

    def add(self, t, c2s, data=b'', flags=dpkt.tcp.TH_ACK, mss_opt=None, **meta):
        self.events.append((t, c2s, data, flags, mss_opt, meta))

    def handshake(self):
        r, h = self.rtt, self.hs_rtt
        self.add(0, True, flags=dpkt.tcp.TH_SYN, mss_opt=1460)
        self.add(h, False, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, mss_opt=self.mss)
        self.add(h, True, client_hello(HOST))
        for k in range(5):
            self.add(h + r + k * 1e-4, False, b'\x17' * self.payload)
        self.add(h + 2 * r, True, b'\x17' * 64)       # Finished
        return h + 2 * r

    def request(self, t, size=120):
        self.add(t, True, b'\x17' * size)

    def burst(self, t, n, spread=0.0, lose=(), uncaptured=()):
        """t부터 n세그먼트. spread>0이면 그 시간 동안 고르게(페이싱)"""
        for k in range(n):
            meta = {}
            if k in lose:
                self._token += 1
                meta['lost'] = self._token
                self.lost_pending.append(self._token)
            elif k in uncaptured:
                meta['uncaptured'] = True
            self.add(t + (spread * k / n if spread else k * 1e-5), False, b'\x17' * self.payload, **meta)

    def retransmit(self, t):
        """사라진 세그먼트를 t부터 다시 보낸다(빠른 재전송 또는 RTO)"""
        for k, token in enumerate(self.lost_pending):
            self.add(t + k * 1e-5, False, b'\x17' * self.payload, retx=token)
        self.lost_pending = []

    def duplicate(self, t):
        """이미 도착한 마지막 세그먼트를 t에 또 보낸다"""
        self.add(t, False, b'\x17' * self.payload, dup=True)

    def _plan(self, ev):
        """1차: 서버 세그먼트의 seq, 클라이언트가 받았는지, 캡처되는지, 그 직후 클라이언트 ACK 값과 SACK 블록을 정한다."""
        nxt = SERVER_ISN            # 서버가 다음에 보낼 새 데이터의 seq
        rcv = SERVER_ISN            # 클라이언트가 연속해서 받은 데이터의 끝
        got = []                    # rcv 뒤에 순서가 어긋나 먼저 받은 구간 [(start, end)]
        token_seq, last_new = {}, None
        acks, cnt, plan = [], 0, []
        for t, c2s, data, flags, mss_opt, meta in ev:
            if c2s:
                plan.append(None); continue
            if flags & dpkt.tcp.TH_SYN:
                plan.append({'seq': nxt, 'captured': True, 'rcv_after': nxt + 1}); nxt += 1; rcv = nxt; continue
            if 'retx' in meta:
                seq = token_seq[meta['retx']]
            elif meta.get('dup'):
                seq = last_new
            else:
                seq = nxt; nxt += len(data); last_new = seq
                if 'lost' in meta:
                    token_seq[meta['lost']] = seq
            end = seq + len(data)
            received = 'lost' not in meta
            plan.append({'seq': seq, 'captured': received and not meta.get('uncaptured')})
            if not received:
                continue
            dsack = None
            if end <= rcv or any(s <= seq and end <= e for s, e in got):
                dsack = (seq, end)                       # 이미 받은 데이터를 또 받음
            elif seq <= rcv:
                rcv = max(rcv, end)
            else:
                got.append((seq, end))
            got.sort()
            while got and got[0][0] <= rcv:              # 구멍이 채워지면 연속 구간을 늘린다
                rcv = max(rcv, got.pop(0)[1])
            plan[-1]['rcv_after'] = rcv
            cnt += 1
            if cnt % 2 == 0 or got or dsack or 'retx' in meta:
                blocks = ([dsack] if dsack else []) + got[:3]
                acks.append((t + 1e-6, True, b'', dpkt.tcp.TH_ACK, None, {'ack': rcv, 'sack': blocks}))
        return plan, acks

    def write(self, path):
        ev = sorted(self.events, key=lambda e: e[0])
        plan, acks = self._plan(ev)
        ev = sorted([e + (p,) for e, p in zip(ev, plan)] + [a + (None,) for a in acks], key=lambda e: e[0])
        client_times, client_vals = [], []
        w = dpkt.pcap.Writer(open(path, 'wb'))
        cseq, rcv = CLIENT_ISN, SERVER_ISN
        for t, c2s, data, flags, mss_opt, meta, p in ev:
            if c2s:
                tsval, tsecr = 100000 + int(t * 1000), 0
                client_times.append(t); client_vals.append(tsval)
            else:
                if 'rcv_after' in p:
                    rcv = p['rcv_after']                  # 클라이언트가 이 세그먼트를 받은 뒤의 상태
                if not p['captured']:
                    continue
                tsval = 900000 + int(t * 1000)
                # 서버가 이 패킷을 보낸 시각 ≈ t - rtt/2, 그때 서버에 도착해 있던 클라이언트 패킷 = 보낸 시각 ≤ t - rtt
                cur_rtt = self.rtt
                for since, r in self.rtt_from:
                    if t >= since:
                        cur_rtt = r
                k = bisect.bisect_right(client_times, t - cur_rtt + 1e-9) - 1
                tsecr = client_vals[k] if k >= 0 else (client_vals[0] if client_vals else 0)
            opts = b''
            if mss_opt:
                opts += struct.pack('>BBH', 2, 4, mss_opt)
            opts += b'\x01\x01' + struct.pack('>BBII', 8, 10, tsval, tsecr)
            if c2s and meta.get('sack'):
                blocks = meta['sack']
                opts += b'\x01\x01' + struct.pack('>BB', 5, 2 + 8 * len(blocks)) + b''.join(struct.pack('>II', s, e) for s, e in blocks)
            tcp = dpkt.tcp.TCP(sport=50000 if c2s else self.port, dport=self.port if c2s else 50000, flags=flags, opts=opts, data=data)
            tcp.off = 5 + len(opts) // 4
            if c2s:
                tcp.seq = cseq; cseq += max(len(data), 1 if flags & dpkt.tcp.TH_SYN else 0)
                ack = meta.get('ack', rcv)
                tcp.ack = ack if ack > SERVER_ISN else 0      # 클라이언트가 연속해서 받은 서버 데이터 다음 바이트
            else:
                tcp.seq = p['seq']
            ip = dpkt.ip.IP(src=C if c2s else S, dst=S if c2s else C, p=6, data=tcp)
            ip.len = 20 + len(bytes(tcp))
            w.writepkt(bytes(dpkt.ethernet.Ethernet(src=b'\x01' * 6, dst=b'\x02' * 6, type=0x0800, data=ip)), ts=T0 + t)
