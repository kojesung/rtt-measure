"""불필요한 재전송: 원본은 도착했는데 서버가 마지막 세그먼트를 또 보낸다(ACK 손실, 이른 RTO, TLP)."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.02, 5)
    t2 = t + 0.04
    f.request(t2)
    f.burst(t2 + 0.02, 30)
    f.burst(t2 + 0.04, 60)
    f.duplicate(t2 + 0.08)                  # 2 RTT 동안 ACK를 못 받았다고 보고 마지막 세그먼트를 다시 보냄
    f.write(path)


EXPECTED = {
    'rtt_ms': 20.0,
    'stages': [{}, {}],
    'loss': {'duplicate_segments': 1, 'late_segments': 0, 'capture_missed_ranges': 0, 'stages': [2]},
}
