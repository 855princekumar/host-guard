# Dashboard files

- `app.js`, `app.css`: the host-guard dashboard (same licence as host-guard).
- `echarts.min.js`: [Apache ECharts](https://echarts.apache.org) 6.1.0, unmodified `dist/echarts.min.js`
  of the npm package `echarts@6.1.0` (registry integrity
  `sha512-q0yaFPggC9FUdsWH4blavRWFmxdrIodbkoKNAjJudAI6CA9gNPxHtV2RcZNEepZVlk4yvBYkOkbk6HIVpIyHZA==`).
  Apache License 2.0: [ECHARTS-LICENSE.txt](ECHARTS-LICENSE.txt), [ECHARTS-NOTICE.txt](ECHARTS-NOTICE.txt).

The panel serves only the files it names (`STATIC_FILES` in `hgpanel.py`), from this folder,
and the page checks each one's sha384 (Subresource Integrity) before it runs.
