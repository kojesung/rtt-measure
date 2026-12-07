"""합성 캡처 케이스를 만들어 analyze.py로 분석하고, 케이스마다 적어 둔 기대값과 비교한다.

케이스는 tests/cases/<이름>/ 폴더 하나에 하나씩 있다.
  case.py    build(path): 합성 pcap을 만든다. EXPECTED: 기대값
  README.md  이 케이스가 재현하는 실측 상황과 기대값의 근거
EXPECTED에 'port'가 있으면 analyze.py에 --port로 넘긴다(없으면 analyze.py 기본값 443).

사용:
  python tests/run_cases.py                      # 저장소의 analyze.py로 전체 케이스
  python tests/run_cases.py --only early-flush   # 케이스 하나만
  python tests/run_cases.py --analyze 다른/analyze.py   # 다른 버전과 비교할 때

기대값과 다르면 FAIL을 출력하고 종료 코드 1로 끝난다.
"""
import argparse, importlib.util, json, os, subprocess, sys, tempfile

D = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D)
from gen import HOST

DEFAULT_ANALYZE = os.path.join(D, '..', 'skills', 'rtt-measure', 'scripts', 'analyze.py')

# 라운드 경계 근처의 세그먼트 몇 개는 TCP timestamp 해상도(1ms) 때문에 이웃 라운드로 넘어갈 수 있다.
# 라운드 수는 정확히 맞아야 하고, 라운드 크기는 이만큼까지 차이를 허용한다.
ROUND_TOLERANCE = 3
MS_TOLERANCE = 5.0      # 서버 대기·긴 대기(ms)
RTT_TOLERANCE = 0.5     # 전송 중 RTT(ms)


def load_cases():
    root = os.path.join(D, 'cases')
    cases = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name, 'case.py')
        if not os.path.isfile(path):
            continue
        spec = importlib.util.spec_from_file_location(f'case_{name.replace("-", "_")}', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cases.append((name, mod))
    return cases


def analyze(script, pcap, port=None):
    cmd = [sys.executable, '-I', script, pcap, '--host', HOST] + (['--port', str(port)] if port else [])
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip())
    return json.loads(out.stdout)


def close_list(got, want, tol):
    return len(got) == len(want) and all(abs(g - w) <= tol for g, w in zip(got, want))


def compare(result, expected):
    """기대값과 다른 항목을 문장 목록으로 돌려준다. 빈 목록이면 통과."""
    if 'error' in result:
        return [f"분석 실패: {result['error']}"]
    errors = []
    if 'rtt_ms' in expected and abs(result['rtt_ms'] - expected['rtt_ms']) > RTT_TOLERANCE:
        errors.append(f"전송 중 RTT {result['rtt_ms']}ms (기대 {expected['rtt_ms']}ms)")
    want_stages = expected.get('stages', [])
    got_stages = result['stages']
    if len(got_stages) != len(want_stages):
        errors.append(f"단계 수 {len(got_stages)} (기대 {len(want_stages)})")
    for w, g in zip(want_stages, got_stages):
        i = g['index']
        rounds = g['round_segments']
        if 'rounds' not in w:
            pass
        elif len(rounds) != len(w['rounds']):
            errors.append(f"{i}단계 라운드 수 {len(rounds)} {rounds} (기대 {len(w['rounds'])} {w['rounds']})")
        elif not close_list(rounds, w['rounds'], ROUND_TOLERANCE):
            errors.append(f"{i}단계 라운드 크기 {rounds} (기대 {w['rounds']}, 허용 ±{ROUND_TOLERANCE})")
        if 'bandwidth_limited' in w and g['bandwidth_limited'] != w['bandwidth_limited']:
            errors.append(f"{i}단계 대역폭 제한 {g['bandwidth_limited']} (기대 {w['bandwidth_limited']})")
        for key in ('server_waits_ms', 'stalls_ms'):
            if key in w and not close_list(g.get(key, []), w[key], MS_TOLERANCE):
                errors.append(f"{i}단계 {key} {g.get(key)} (기대 {w[key]}, 허용 ±{MS_TOLERANCE}ms)")
    # 손실 흔적: 기대값에 없으면 '손실 없음'을 기대한다(손실 없는 케이스에서 잘못 잡지 않는지 확인)
    want_loss = expected.get('loss', NO_LOSS)
    got_loss = result.get('loss')
    if got_loss is None:
        errors.append("loss 필드가 없음 (손실 흔적을 내지 않는 analyze.py)")
    else:
        for key, want in want_loss.items():
            if got_loss.get(key) != want:
                errors.append(f"loss.{key} {got_loss.get(key)} (기대 {want})")
    return errors


NO_LOSS = {'duplicate_segments': 0, 'late_segments': 0, 'capture_missed_ranges': 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--analyze', default=DEFAULT_ANALYZE, help='검사할 analyze.py 경로')
    ap.add_argument('--only', help='이 이름의 케이스만 실행')
    ap.add_argument('--keep', help='만든 pcap을 이 폴더에 남긴다(기본은 임시 폴더)')
    a = ap.parse_args()

    out_dir = a.keep or tempfile.mkdtemp(prefix='rtt-cases-')
    os.makedirs(out_dir, exist_ok=True)
    fail = 0
    for name, mod in load_cases():
        if a.only and name != a.only:
            continue
        pcap = os.path.join(out_dir, name + '.pcap')
        mod.build(pcap)
        result = analyze(a.analyze, pcap, mod.EXPECTED.get('port'))
        errors = compare(result, mod.EXPECTED)
        summary = [(s['index'], s['round_segments'], '대역폭 제한' if s['bandwidth_limited'] else '')
                   for s in result.get('stages', [])]
        print(f"{'FAIL' if errors else 'OK  '} {name}: {summary}")
        for e in errors:
            print(f"     - {e}")
        fail += bool(errors)
    print(f"\n{'실패 ' + str(fail) + '건' if fail else '전체 통과'}")
    sys.exit(1 if fail else 0)


if __name__ == '__main__':
    main()
