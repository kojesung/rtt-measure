"""capture.py의 tcpdump 시작·종료 처리를 가짜 tcpdump로 확인한다(sudo나 네트워크 없이 돈다).

  1) 'listening on' 줄이 나올 때까지 기다린 뒤에 돌아온다(고정 1초가 아니라 준비된 시점)
  2) 준비 전에 tcpdump가 끝나면(권한 없음 등) 오류 메시지와 함께 멈춘다
  3) 'listening on'이 끝내 안 나오면 시간 제한 뒤 멈춘다
  4) 종료할 때 'N packets dropped by kernel' 등 통계를 읽는다
  5) tcpdump 명령에 --immediate-mode가 들어 있다
"""
import os, stat, sys, tempfile, textwrap, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'skills', 'rtt-measure', 'scripts'))
import capture

fail = 0
def check(name, ok, detail=''):
    global fail
    fail += not ok
    print(f"{'OK ' if ok else 'FAIL'} {name}: {detail}")


def fake_tcpdump(folder, body):
    """PATH 맨 앞에 둘 가짜 tcpdump. body는 파이썬 코드"""
    path = os.path.join(folder, 'tcpdump')
    with open(path, 'w') as f:
        f.write(f"#!{sys.executable}\nimport signal, sys, time\n" + textwrap.dedent(body))
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


def with_fake(body, fn):
    with tempfile.TemporaryDirectory() as d:
        fake_tcpdump(d, body)
        old = os.environ['PATH']
        os.environ['PATH'] = d + os.pathsep + old
        try:
            return fn()
        finally:
            os.environ['PATH'] = old


def exits(fn):
    """sys.exit로 멈추면 그 메시지, 아니면 None"""
    try:
        fn()
    except SystemExit as e:
        return str(e)
    return None


# 1) 1.5초 뒤 준비 완료(그 시각을 파일에 남김), SIGINT를 받으면 종료 통계를 출력하는 tcpdump.
#    가짜 스크립트 실행 자체에 수백 ms가 걸릴 수 있어서, 절대 시간이 아니라 '준비 줄을 출력한 시각'과 비교한다.
NORMAL = """
import os
def stop(*_):
    sys.stderr.write('10 packets captured\\n12 packets received by filter\\n2 packets dropped by kernel\\n')
    sys.stderr.flush(); sys.exit(0)
signal.signal(signal.SIGINT, stop)
time.sleep(1.5)
open(os.environ['FAKE_READY_FILE'], 'w').write(repr(time.time()))
sys.stderr.write('tcpdump: listening on en0, link-type EN10MB (Ethernet), snapshot length 524288 bytes\\n'); sys.stderr.flush()
while True:
    time.sleep(0.1)
"""
def normal():
    with tempfile.TemporaryDirectory() as d:
        os.environ['FAKE_READY_FILE'] = os.path.join(d, 'ready')
        cap = capture.start_capture('en0', os.devnull)
        returned = time.time()
        ready = float(open(os.environ['FAKE_READY_FILE']).read()) if os.path.exists(os.environ['FAKE_READY_FILE']) else None
        stats = capture.stop_capture(cap)
        return ready, returned, stats
ready, returned, stats = with_fake(NORMAL, normal)
check('준비 줄이 나오기 전에는 돌아오지 않음', ready is not None and returned >= ready,
      f'돌아온 시각 − 준비 시각 = {returned - ready:+.3f}s' if ready else '돌아왔을 때 아직 준비 전')
check('준비되면 바로 돌아옴', ready is not None and returned - ready < 0.3,
      f'{returned - ready:+.3f}s' if ready else '')
check('커널 드롭 수를 읽음', stats['dropped_by_kernel'] == 2, stats)
check('기록한 패킷 수를 읽음', stats['captured'] == 10 and stats['received_by_filter'] == 12, stats)

# 2) 권한이 없어 바로 끝나는 tcpdump
DENIED = """
sys.stderr.write('tcpdump: en0: You don\\'t have permission to capture on that device\\n'); sys.exit(1)
"""
msg = with_fake(DENIED, lambda: exits(lambda: capture.start_capture('en0', os.devnull)))
check('권한 없음이면 멈추고 이유를 알림', msg is not None and 'permission' in msg and '--no-capture' in msg, msg)

# 3) 준비 줄을 끝내 출력하지 않는 tcpdump
SILENT = """
while True:
    time.sleep(0.1)
"""
t0 = time.time()
msg = with_fake(SILENT, lambda: exits(lambda: capture.start_capture('en0', os.devnull, timeout=0.5)))
check('준비 줄이 없으면 시간 제한 뒤 멈춤', msg is not None and 'listening on' in msg and time.time() - t0 < 3, msg)

# 4) 통계 파싱: 실제 macOS tcpdump 4.99 출력, 단수형, 인터페이스 드롭 줄이 있는 libpcap
real = ('tcpdump: listening on en0, link-type EN10MB (Ethernet), snapshot length 524288 bytes\n'
        '171 packets captured\n196 packets received by filter\n0 packets dropped by kernel')
check('macOS 실제 출력', capture.capture_stats(real) == {'captured': 171, 'received_by_filter': 196,
                                                       'dropped_by_kernel': 0, 'dropped_by_interface': None},
      capture.capture_stats(real))
check('단수형(1 packet)', capture.capture_stats('1 packet dropped by kernel')['dropped_by_kernel'] == 1)
check('인터페이스 드롭', capture.capture_stats('3 packets dropped by interface')['dropped_by_interface'] == 3)
check('통계가 없으면 None', capture.capture_stats('')['dropped_by_kernel'] is None)

# 5) 명령
cmd = capture.tcpdump_cmd('en0', '/tmp/x.pcap')
check('--immediate-mode 포함', '--immediate-mode' in cmd, cmd)
check('-U와 -w 유지', '-U' in cmd and cmd[cmd.index('-w') + 1] == '/tmp/x.pcap', cmd)

sys.exit(1 if fail else 0)
