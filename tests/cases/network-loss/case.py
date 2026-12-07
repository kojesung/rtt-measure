"""네트워크 손실: 2단계 둘째 라운드의 세그먼트 하나가 네트워크에서 사라지고, 약 1 RTT 뒤 재전송된다.
캡처 위치가 클라이언트라서 사라진 원본은 캡처에 없고, 재전송본 한 번만 (순서가 뒤바뀌어) 보인다."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.02, 5)
    t2 = t + 0.04
    f.request(t2)
    f.burst(t2 + 0.02, 30)
    f.burst(t2 + 0.04, 60, lose={10})       # 둘째 라운드 11번째 세그먼트가 사라짐
    f.retransmit(t2 + 0.06)                 # 중복 ACK + SACK를 받은 서버가 다시 보냄
    f.burst(t2 + 0.0601, 40)
    f.write(path)


EXPECTED = {
    'rtt_ms': 20.0,
    'stages': [{}, {}],
    'loss': {'duplicate_segments': 0, 'late_segments': 1, 'capture_missed_ranges': 0, 'stages': [2]},
}
