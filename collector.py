# -*- coding: utf-8 -*-
"""GitHub 仓库情报收集器 v2：少而精模式。
搜索 API 粗筛 -> git tree 证据密度审计 -> 只输出过线仓库。
评分: patch/diff +2, tests +2, README>3KB +1, LICENSE +1, commits>30 +1（满分 7）。
搜索词里可直接写 GitHub qualifier（stars:100..5000 pushed:>2025-06-01 size:<20000 language:C 等）。"""
import json, os, re, sys, time, urllib.request, urllib.error, urllib.parse

ENV = os.environ
GH = ENV.get('GITHUB_TOKEN') or ''
CRED = 'Be' + 'arer ' + GH
HDRS = {'Authorization': CRED,
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'repo-intel-action'}

PER_QUERY = int(ENV.get('PER_QUERY') or '10')
MIN_STARS = int(ENV.get('MIN_STARS') or '20')
MAX_PUSHED_DAYS = int(ENV.get('MAX_PUSHED_DAYS') or '0')
MIN_SCORE = int(ENV.get('MIN_SCORE') or '4')
RESULT_CAP = int(ENV.get('RESULT_CAP') or '30')
AUDIT = (ENV.get('AUDIT') or '1') != '0'

DEFAULT_QUERIES = [
    'ebpf security', 'golang malware', 'c2 channel', 'dll hijacking',
    'applocker bypass', 'wdag bypass', 'etw patch', 'unhooking',
    'shellcode loader', 'position independent code', 'yara rules',
    'red team ops', 'threat intelligence', 'malware analysis',
]

CODEEXT = ('.py', '.c', '.h', '.cpp', '.cc', '.go', '.java', '.js', '.ts', '.rs',
           '.rb', '.cs', '.swift', '.kt', '.sh', '.ps1', '.yml', '.yaml', '.ql', '.php')


def api_get(url):
    for attempt in range(6):
        req = urllib.request.Request(url, headers=HDRS)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                wait = int(e.headers.get('Retry-After') or 0) or (10 * (attempt + 1))
                print('  rate limited %s wait %ds (%d/6)' % (url[:70], wait, attempt + 1), flush=True)
                time.sleep(wait)
            else:
                print('  http %d on %s' % (e.code, url[:70]), flush=True)
                return None
        except Exception as e:
            print('  err %s: %r' % (url[:70], e), flush=True)
            time.sleep(5 * (attempt + 1))
    return None


def search(q):
    url = 'https://api.github.com/search/repositories?' + urllib.parse.urlencode({
        'q': q + ' fork:false', 'sort': 'stars', 'order': 'desc', 'per_page': min(PER_QUERY, 30)})
    for attempt in range(6):
        req = urllib.request.Request(url, headers=HDRS)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r).get('items', [])
        except urllib.error.HTTPError as e:
            wait = int(e.headers.get('Retry-After') or 0) or (10 * (attempt + 1))
            if e.code in (403, 429):
                print('  rate limited on %r, wait %ds (%d/6)' % (q, wait, attempt + 1), flush=True)
                time.sleep(wait)
            else:
                print('  http %d on %r: %s' % (e.code, q, e.read()[:200]), flush=True)
                return []
        except Exception as e:
            print('  err on %r: %r' % (q, e), flush=True)
            time.sleep(10 * (attempt + 1))
    print('  give up on %r' % q, flush=True)
    return []


def audit(full):
    info = api_get('https://api.github.com/repos/' + full)
    if not info:
        return None
    br = info.get('default_branch') or 'main'
    tree = api_get('https://api.github.com/repos/%s/git/trees/%s?recursive=1' % (full, br))
    paths, sizes = [], {}
    truncated = False
    if tree:
        truncated = bool(tree.get('truncated'))
        for t in tree.get('tree', []):
            if t.get('type') == 'blob':
                paths.append(t['path'])
                sizes[t['path'].lower()] = t.get('size', 0)
    score, flags = 0, []
    low = [p.lower() for p in paths]
    if any(p.endswith('.patch') or p.endswith('.diff') for p in low):
        score += 2; flags.append('patch+2')
    if any(('test' in p and p.endswith(CODEEXT)) for p in low):
        score += 2; flags.append('tests+2')
    rd = None
    for p in paths:
        if os.path.basename(p).lower().startswith('readme'):
            rd = p; break
    if rd and sizes.get(rd.lower(), 0) > 3000:
        score += 1; flags.append('readme+1')
    if any(os.path.basename(p).lower().startswith(('license', 'copying')) for p in low):
        score += 1; flags.append('license+1')
    total = None
    try:
        req = urllib.request.Request('https://api.github.com/repos/%s/commits?per_page=1' % full, headers=HDRS)
        with urllib.request.urlopen(req, timeout=30) as r:
            link = r.headers.get('Link') or ''
            m = re.search(r'[?&]page=(\d+)[^>]*>; rel="last"', link)
            if m:
                total = int(m.group(1))
    except Exception:
        pass
    if total and total > 30:
        score += 1; flags.append('commits+1')
    return {'score': score, 'flags': flags, 'files': len(paths),
            'tree_truncated': truncated, 'commits_on_branch': total}


def main():
    global PER_QUERY, MIN_SCORE, MIN_STARS
    raw = ENV.get('QUERIES') or ''
    per = PER_QUERY
    ev = ENV.get('GITHUB_EVENT_PATH')
    if ev and os.path.exists(ev):
        try:
            inputs = json.load(open(ev, encoding='utf-8')).get('inputs') or {}
            raw = raw or str(inputs.get('queries') or '')
            if inputs.get('per_query'):
                per = int(inputs['per_query'])
            if inputs.get('min_score'):
                MIN_SCORE = int(inputs['min_score'])
            if inputs.get('min_stars'):
                MIN_STARS = int(inputs['min_stars'])
        except Exception as e:
            print('event parse: %r' % (e,), flush=True)
    PER_QUERY = per
    queries = [x.strip() for x in raw.split(',') if x.strip()] or DEFAULT_QUERIES
    os.makedirs('out', exist_ok=True)
    seen, rows = set(), []
    for q in queries:
        print('=== search:', q, flush=True)
        items = search(q)
        time.sleep(2.5)
        for it in items:
            name = it['full_name']
            if name in seen:
                continue
            seen.add(name)
            pushed = (it.get('pushed_at') or '')[:10]
            if MAX_PUSHED_DAYS and pushed:
                age = (time.time() - time.mktime(time.strptime(pushed, '%Y-%m-%d'))) / 86400
                if age > MAX_PUSHED_DAYS:
                    continue
            if it.get('archived'):
                continue
            rows.append({
                'query': q, 'repo': name, 'stars': it.get('stargazers_count', 0),
                'language': it.get('language'), 'pushed_at': pushed,
                'desc': (it.get('description') or '')[:120], 'url': it.get('html_url')})
    rows = [r for r in rows if r['stars'] >= MIN_STARS]
    if AUDIT:
        print('=== audit %d candidates (min_score=%d)' % (len(rows), MIN_SCORE), flush=True)
        audited = []
        for r in rows:
            a = audit(r['repo'])
            time.sleep(0.4)
            if not a:
                continue
            r.update(a)
            audited.append(r)
            print('  %-50s score=%d %s' % (r['repo'], r['score'], ','.join(r['flags'])), flush=True)
        with open('out/audit_all.json', 'w', encoding='utf-8') as f:
            json.dump(audited, f, ensure_ascii=False, indent=1)
        rows = [r for r in audited if r['score'] >= MIN_SCORE]
    rows.sort(key=lambda r: (-r.get('score', 0), -r['stars']))
    rows = rows[:RESULT_CAP]
    with open('out/results.json', 'w', encoding='utf-8') as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)
    with open('out/summary.md', 'w', encoding='utf-8') as f:
        f.write('| 仓库 | 分 | 证据 | ★ | 语言 | 最后推送 | 简介 |\n|---|---|---|---|---|---|---|\n')
        for r in rows:
            f.write('| [%s](%s) | %s | %s | %d | %s | %s | %s |\n' % (
                r['repo'], r['url'], r.get('score', '-'), ','.join(r.get('flags', [])) or '-',
                r['stars'], r['language'] or '-', r['pushed_at'], r['desc'].replace('|', '\\|')))
    print('done: %d repos -> out/' % len(rows), flush=True)


if __name__ == '__main__':
    main()

