# repo-intel

用 GitHub Actions 自带的 GITHUB_TOKEN 批量跑仓库搜索，绕开本机 IP 限流。

## 用法
1. 仓库 Actions 页 → repo-intel → Run workflow
2. queries 留空 = 用内置免杀挖矿清单；也可以自己填逗号分隔的搜索词
3. 跑完在 run 页面看 Summary 表格，或下载 artifact 里的 results.json / summary.md

## 环境变量（改 collector.py 顶部）
- PER_QUERY: 每个词取前 N 个（默认 10）
- MIN_STARS: 星数下限（默认 20）
- MAX_PUSHED_DAYS: 只要最近 N 天内有推送的仓库（默认 0=不过滤）

限额说明：GITHUB_TOKEN 搜索 30 次/分、核心 API 1000 次/时（每次 run 独立刷新）。
