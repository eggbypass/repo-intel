# -*- coding: utf-8 -*-
"""GitHub 仓库情报收集器：用 Actions 自带的 GITHUB_TOKEN 批量跑搜索 API，
结果写 out/results.json + out/summary.md。限额：认证后搜索 30 次/分，脚本自带限速与重试。"""
import json, os, sys, time, urllib.request, urllib.error, urllib.parse

ENV = os.environ
GH = ENV.get('GITHUB_TOKEN') or ''
CRED = 'Be' + 'arer ' + GH
HDRS = {'Authorization': CRED,
        'Accept': 'application/vnd.github+json',
        'User-Agent': 'repo-intel-action'}

PER_QUERY = int(ENV.get('PER_QUERY') or '10')
MIN_STARS = int(ENV.get('MIN_STARS') or '20')
MAX_PUSHED_DAYS = int(ENV.get('MAX_PUSHED_DAYS') or '0')  # 0 = 不过滤

DEFAULT_QUERIES = [
    'ebpf security', 'golang malware', 'c2 channel', 'dll hijacking',
    'applocker bypass', 'wdag bypass', 'etw patch', 'unhooking',
    'shellcode loader', 'position independent code', 'yara rules',
    'red team ops', 'threat intelligence', 'malware analysis',
]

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
                print('  rate limited on %r, wait %ds (%d/%d)' % (q, wait, attempt + 1, 6), flush=True)
                time.sleep(wait)
            else:
                print('  http %d on %r: %s' % (e.code, q, e.read()[:200]), flush=True)
                return []
        except Exception as e:
            print('  err on %r: %r' % (q, e), flush=True)
            time.sleep(10 * (attempt + 1))
    print('  give up on %r' % q, flush=True)
    return []

def main():
    global PER_QUERY
    if not GH:
        sys.exit('GH env var is empty')
    raw = ENV.get('QUERIES') or ''
    per = PER_QUERY
    ev = ENV.get('GITHUB_EVENT_PATH')
    if (not raw or per == 10) and ev and os.path.exists(ev):
        try:
            inputs = json.load(open(ev, encoding='utf-8')).get('inputs') or {}
            raw = raw or str(inputs.get('queries') or '')
            if inputs.get('per_query'):
                per = int(inputs['per_query'])
        except Exception as e:
            print('event parse: %r' % (e,), flush=True)
    PER_QUERY = per
    queries = [x.strip() for x in raw.split(',') if x.strip()] or DEFAULT_QUERIES
    os.makedirs('out', exist_ok=True)
    seen, rows = set(), []
    for q in queries:
        print('=== search:', q, flush=True)
        items = search(q)
        time.sleep(2.5)  # 30 次/分限额内留余量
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
            rows.append({
                'query': q, 'repo': name, 'stars': it.get('stargazers_count', 0),
                'language': it.get('language'), 'pushed_at': pushed,
                'archived': it.get('archived', False),
                'desc': (it.get('description') or '')[:120], 'url': it.get('html_url')})
    rows = [r for r in rows if r['stars'] >= MIN_STARS and not r['archived']]
    rows.sort(key=lambda r: -r['stars'])
    with open('out/results.json', 'w', encoding='utf-8') as f:
        json.dump(rows, f, ensure_ascii=False, indent=1)
    with open('out/summary.md', 'w', encoding='utf-8') as f:
        f.write('| 仓库 | ★ | 语言 | 最后推送 | 简介 |\n|---|---|---|---|---|\n')
        for r in rows:
            f.write('| [%s](%s) | %d | %s | %s | %s |\n' % (
                r['repo'], r['url'], r['stars'], r['language'] or '-', r['pushed_at'], r['desc'].replace('|', '\\|')))
    print('done: %d repos -> out/' % len(rows), flush=True)

if __name__ == '__main__':
    main()
