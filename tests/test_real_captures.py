"""실측 캡처 회귀 테스트: 실제 캡처를 지금 코드로 분석한 결과가 저장해 둔 기준값과 같은지 확인한다.

정답 비교가 아니라 "코드를 고친 뒤 무엇이 바뀌었나"를 보는 테스트다. 손으로 정답을 확인한 캡처는 블로그 2개뿐이라,
나머지는 지금 출력을 기준값으로 저장해 두고 수정 전후를 비교한다. 바뀐 항목은 PR에서 의도한 변화인지 설명해야 한다.

캡처와 기준값은 커밋하지 않는다(호스트·네트워크 정보가 들어 있다). 캡처가 없는 컴퓨터에서는 건너뛴다.

사용:
  python tests/test_real_captures.py                    # 기준값과 비교
  python tests/test_real_captures.py --update           # 지금 결과로 기준값 저장(의도한 변화를 확인한 뒤에만)

환경 변수:
  RTT_CAPTURE_DIRS  캡처를 찾을 폴더들(os.pathsep으로 구분). 기본: 저장소의 local-data
  RTT_BASELINE      기준값 파일. 기본: local-data/real-baseline.json

캡처의 호스트는 같은 폴더의 run-N.json(capture.py가 남김) 또는 <이름>-capture.pcapng 옆의 <이름>*.json에서 읽는다.
"""
import argparse, glob, json, os, subprocess, sys, tempfile

D = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(D)
SCRIPTS = os.path.join(REPO, 'skills', 'rtt-measure', 'scripts')
TARGET_STAGE = 2

STAGE_KEYS = ('index', 'request_count', 'segments', 'bytes', 'round_segments', 'bandwidth_limited',
              'stalls_ms', 'server_waits_ms', 'overlaps_previous')
RUN_KEYS = ('error', 'rtt_ms', 'handshake_rtt_ms', 'mss', 'payload_per_segment', 'tls_server_segments',
            'init_cwnd_lower_bound', 'retransmissions', 'loss')


def capture_dirs():
    env = os.environ.get('RTT_CAPTURE_DIRS')
    dirs = env.split(os.pathsep) if env else [os.path.join(REPO, 'local-data')]
    return [os.path.abspath(d) for d in dirs if d and os.path.isdir(d)]


def host_of(pcap):
    d, base = os.path.dirname(pcap), os.path.basename(pcap)
    stem = base.split('.')[0]
    candidates = [os.path.join(d, stem + '.json')]                               # run-1.pcap → run-1.json
    if stem.endswith('-capture'):                                                 # before-capture.pcapng → before*.json
        candidates += sorted(glob.glob(os.path.join(d, stem[:-len('-capture')] + '*.json')))
    for c in candidates:
        if os.path.isfile(c):
            try:
                x = json.load(open(c))
                x = x[0] if isinstance(x, list) else x
                if x.get('host'):
                    return x['host']
            except (ValueError, OSError):
                pass
    return None


def find_captures():
    out = []
    for root in capture_dirs():
        label = os.path.basename(root)
        for p in sorted(glob.glob(os.path.join(root, '**', '*.pcap*'), recursive=True)):
            out.append((f"{label}/{os.path.relpath(p, root)}", p))
    return out


def run(script, *args):
    r = subprocess.run([sys.executable, '-I', os.path.join(SCRIPTS, script), *args], capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr


def summarize(a):
    s = {k: a.get(k) for k in RUN_KEYS if k in a}
    s['stages'] = [{k: st.get(k) for k in STAGE_KEYS} for st in a.get('stages', [])]
    return s


def current_results():
    """{캡처 키: 분석 요약} 과 {묶음 키: budget 출력}. 묶음 = 같은 폴더·같은 호스트의 회차들"""
    results, groups, raw = {}, {}, {}
    for key, path in find_captures():
        host = host_of(path)
        if not host:
            results[key] = {'skipped': '호스트를 알 수 없음'}
            continue
        code, out, err = run('analyze.py', path, '--host', host)
        if code != 0:
            results[key] = {'error': err.strip().splitlines()[-1] if err.strip() else f'종료 코드 {code}'}
            continue
        a = json.loads(out)
        a['file'] = key            # budget 출력에 들어가는 경로를 컴퓨터와 무관하게
        raw[key] = a
        results[key] = summarize(a)
        groups.setdefault(f"{os.path.dirname(key)} [{host}]", []).append(key)
    budgets = {}
    with tempfile.TemporaryDirectory() as tmp:
        for g, keys in sorted(groups.items()):
            files = []
            for k in keys:
                f = os.path.join(tmp, f"{len(files)}.json"); json.dump(raw[k], open(f, 'w'), ensure_ascii=False)
                files.append(f)
            code, out, err = run('budget.py', *files, '--target-stage', str(TARGET_STAGE))
            budgets[g] = out if code == 0 else f"[종료 코드 {code}] {err.strip()}"
    return results, budgets


def diff(old, new, path=''):
    if isinstance(old, dict) and isinstance(new, dict):
        out = []
        for k in sorted(set(old) | set(new), key=str):
            out += diff(old.get(k), new.get(k), f"{path}.{k}" if path else str(k))
        return out
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new) and any(isinstance(x, dict) for x in old):
        out = []
        for i, (o, n) in enumerate(zip(old, new)):
            out += diff(o, n, f"{path}[{i}]")
        return out
    return [] if old == new else [f"{path}: {old!r} → {new!r}"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--update', action='store_true', help='지금 결과를 기준값으로 저장')
    a = ap.parse_args()
    baseline_path = os.environ.get('RTT_BASELINE', os.path.join(REPO, 'local-data', 'real-baseline.json'))

    if not find_captures():
        print('건너뜀: 실측 캡처가 없습니다 (RTT_CAPTURE_DIRS로 폴더를 지정하세요)')
        return
    results, budgets = current_results()
    now = {'analysis': results, 'budget': budgets}
    n_ok = sum(1 for r in results.values() if 'stages' in r)
    print(f"캡처 {len(results)}개 (분석 {n_ok}개), 예산 묶음 {len(budgets)}개")

    if a.update:
        os.makedirs(os.path.dirname(baseline_path), exist_ok=True)
        json.dump(now, open(baseline_path, 'w'), ensure_ascii=False, indent=1, sort_keys=True)
        print(f"기준값 저장: {baseline_path}")
        return
    if not os.path.isfile(baseline_path):
        sys.exit(f"기준값이 없습니다: {baseline_path}\n먼저 --update로 저장하세요.")

    base = json.load(open(baseline_path))
    fail = 0
    for key in sorted(set(base['analysis']) | set(results)):
        d = diff(base['analysis'].get(key), results.get(key))
        if d:
            fail += 1
            print(f"CHANGED {key}")
            for line in d:
                print(f"    {line}")
    for g in sorted(set(base['budget']) | set(budgets)):
        old, new = base['budget'].get(g), budgets.get(g)
        if old != new:
            fail += 1
            print(f"CHANGED 예산 {g}")
            o, n = (old or '').splitlines(), (new or '').splitlines()
            for line in [f"  - {x}" for x in o if x not in n] + [f"  + {x}" for x in n if x not in o]:
                print(f"    {line}")
    print('\n기준값과 같음' if not fail else f"\n바뀐 항목 {fail}개. 의도한 변화면 --update로 기준값을 갱신하세요.")
    sys.exit(1 if fail else 0)


if __name__ == '__main__':
    main()
