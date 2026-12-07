"""early flush: HTML 앞부분 3세그먼트를 받자마자 브라우저가 하위 리소스를 요청한다."""
from gen import Flow


def build(path):
    f = Flow(rtt=0.02)
    t = f.handshake()
    f.request(t)
    f.burst(t + 0.017, 3)
    # HTML 앞부분을 받은 직후 나간 요청. 실제 RTT가 handshake 때보다 조금 짧았던 경우
    f.request(t + 0.019)
    f.burst(t + 0.06, 20)
    f.burst(t + 0.08, 50)
    f.burst(t + 0.10, 40)
    f.write(path)


EXPECTED = {
    'rtt_ms': 20.0,
    'stages': [
        # HTML 앞부분과 하위 리소스가 한 단계로 합쳐지지 않고 두 단계로 나뉘어야 한다
        {'rounds': [3], 'bandwidth_limited': False},
        {'rounds': [20, 50, 40], 'bandwidth_limited': False},
    ],
}
